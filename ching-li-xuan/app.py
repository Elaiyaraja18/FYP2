import base64
import io
import logging
import math
import os
import re
import secrets
from decimal import Decimal, InvalidOperation

import pyotp
import qrcode
from dotenv import load_dotenv
from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   send_from_directory, session, url_for)

from audit import log_views
from auth import (MFA_ROLES, check_password, hash_password, lecturer_can_access,
                  lecturer_courses, load_user, role_required)
from crypto_utils import decrypt_field, encrypt_field, mfa_context
from db import get_db_connection
from grade_records import (PAGE_SIZE, admin_grades, create_grade, grade_for_user,
                           lecturer_grades, student_grades, update_grade)
from grading import compute_grade, describe
import rotation
import verify
import report

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY")
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")

MFA_ISSUER = "RBHE Secure Grading System"
MAX_MFA_ATTEMPTS = 5
MAX_PASSWORD_ATTEMPTS = 5
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
STUDENT_ID_RE = re.compile(r"^\d{6}-\d{6}$")  # yyyymm-nnnnnn
STUDENT_PREFIX_RE = re.compile(r"^[0-9-]{1,13}$")
MIN_PASSWORD_LENGTH = 8

DASHBOARDS = {"admin": "admin_dashboard", "lecturer": "lecturer_dashboard",
              "student": "student_dashboard"}


# ---------- Request setup: session user + CSRF ----------

@app.before_request
def load_session_user():
    """g.user is set only for fully logged-in users; a user mid-MFA is not logged in yet."""
    user_id = session.get("user_id")
    g.user = load_user(user_id) if user_id else None
    if user_id and g.user is None:  # account no longer exists
        session.clear()


@app.before_request
def check_csrf():
    """Every POST must carry the per-session token rendered into forms by csrf_token()."""
    if request.method == "POST":
        token = session.get("csrf_token")
        if not token or not secrets.compare_digest(token, request.form.get("csrf_token", "")):
            abort(400, "Invalid or missing form token. Reload the page and try again.")


# Endpoints a user who must change their password can still reach (D11).
PASSWORD_CHANGE_ALLOWED = {"change_password", "logout", "static"}


@app.before_request
def require_password_change():
    """D11: an account created through Admin "Add New Account" must change its initial password
    before doing anything else. Registered after load_session_user, so g.user is already set
    (a user mid-MFA has no g.user yet, so this never interrupts the MFA step). Unknown URLs
    (endpoint None) are left alone so they still return 404."""
    if (g.user is not None and g.user["must_change_password"]
            and request.endpoint is not None
            and request.endpoint not in PASSWORD_CHANGE_ALLOWED):
        return redirect(url_for("change_password"))


@app.context_processor
def inject_csrf_token():
    def csrf_token():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_hex(32)
        return session["csrf_token"]
    return {"csrf_token": csrf_token}


def start_session(user):
    """Completes login: fresh session holding only the user id (role is re-read per request)."""
    session.clear()
    session["user_id"] = user["id"]
    return redirect(url_for(DASHBOARDS[user["role"]]))


def pending_mfa_user():
    """The user who passed the password step but not MFA yet, or None."""
    user_id = session.get("mfa_pending_id")
    if not user_id:
        return None
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT id, email, role, mfa_secret, mfa_nonce, mfa_tag FROM users WHERE id = %s",
                    (user_id,))
        return cur.fetchone()
    finally:
        conn.close()


def stored_mfa_secret(user):
    """Decrypts users.mfa_secret (AES-GCM, bound to this user id)."""
    return decrypt_field(user["mfa_secret"], user["mfa_nonce"], user["mfa_tag"], mfa_context(user["id"]))


def record_failed_mfa():
    """Counts wrong codes; after MAX_MFA_ATTEMPTS the pending login is discarded."""
    session["mfa_attempts"] = session.get("mfa_attempts", 0) + 1
    if session["mfa_attempts"] >= MAX_MFA_ATTEMPTS:
        session.clear()
        flash("Too many incorrect codes. Please sign in again.", "error")
        return redirect(url_for("login"))
    flash("Incorrect code. Try again.", "error")
    return None


# ---------- Authentication ----------

@app.route('/')
def home():
    if g.user:
        return redirect(url_for(DASHBOARDS[g.user["role"]]))
    return redirect(url_for("login"))


@app.route('/login', methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("home"))
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        conn = get_db_connection()
        try:
            cur = conn.cursor(dictionary=True)
            cur.execute("SELECT id, role, hashed_password, mfa_secret FROM users WHERE email = %s",
                        (email,))
            user = cur.fetchone()
        finally:
            conn.close()

        if not check_password(password, user["hashed_password"] if user else None):
            flash("Invalid email or password.", "error")
            return render_template("login.html", email=email), 401

        if user["role"] not in MFA_ROLES:
            return start_session(user)

        session.clear()
        session["mfa_pending_id"] = user["id"]
        if user["mfa_secret"] is None:
            return redirect(url_for("mfa_setup"))
        return redirect(url_for("mfa_verify"))

    return render_template("login.html")


@app.route('/mfa/setup', methods=["GET", "POST"])
def mfa_setup():
    """First-login TOTP enrolment. Only reachable when the account has no MFA secret yet, so
    it can't be used to replace an existing secret."""
    user = pending_mfa_user()
    if user is None:
        return redirect(url_for("login"))
    if user["mfa_secret"] is not None:
        return redirect(url_for("mfa_verify"))

    # The secret stays in the session until the first code verifies; only then is it saved,
    # so an abandoned enrolment doesn't lock the account.
    secret = session.get("mfa_setup_secret")
    if secret is None:
        secret = pyotp.random_base32()
        session["mfa_setup_secret"] = secret
    totp = pyotp.TOTP(secret)

    if request.method == "POST":
        if totp.verify(request.form.get("code", "").strip(), valid_window=1):
            ciphertext, nonce, tag = encrypt_field(secret, mfa_context(user["id"]))
            conn = get_db_connection()
            try:
                cur = conn.cursor()
                cur.execute("""UPDATE users SET mfa_secret = %s, mfa_nonce = %s, mfa_tag = %s
                               WHERE id = %s AND mfa_secret IS NULL""",
                            (ciphertext, nonce, tag, user["id"]))
                conn.commit()
            finally:
                conn.close()
            return start_session(user)
        failed = record_failed_mfa()
        if failed is not None:
            return failed

    uri = totp.provisioning_uri(name=user["email"], issuer_name=MFA_ISSUER)
    buf = io.BytesIO()
    qrcode.make(uri).save(buf, format="PNG")
    qr_data_uri = "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")
    spaced_secret = " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))
    return render_template("mfa_setup.html", qr_data_uri=qr_data_uri, secret=spaced_secret)


@app.route('/mfa/verify', methods=["GET", "POST"])
def mfa_verify():
    user = pending_mfa_user()
    if user is None:
        return redirect(url_for("login"))
    if user["mfa_secret"] is None:
        return redirect(url_for("mfa_setup"))

    if request.method == "POST":
        if pyotp.TOTP(stored_mfa_secret(user)).verify(request.form.get("code", "").strip(),
                                                       valid_window=1):
            return start_session(user)
        failed = record_failed_mfa()
        if failed is not None:
            return failed

    return render_template("mfa_verify.html", email=user["email"])


@app.route('/logout', methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------- Account: change password (all roles; D11, D12) ----------

@app.route('/account/password', methods=["GET", "POST"])
@role_required("admin", "lecturer", "student")
def change_password():
    """Change your own password. Not written to audit_log (D12). No password is ever printed,
    logged, flashed or stored anywhere except as the new bcrypt hash."""
    forced = bool(g.user["must_change_password"])  # first-login version: banner, no Cancel
    if request.method == "POST":
        current = request.form.get("current_password", "")
        new = request.form.get("new_password", "")
        confirm = request.form.get("confirm_password", "")

        conn = get_db_connection()
        try:
            cur = conn.cursor(dictionary=True)
            cur.execute("SELECT hashed_password FROM users WHERE id = %s", (g.user["id"],))
            stored_hash = cur.fetchone()["hashed_password"]
        finally:
            conn.close()

        # Checks in the approved order; only the first failing one is shown.
        if not check_password(current, stored_hash):
            # Same pattern as record_failed_mfa: 5 wrong current passwords end the session.
            session["password_attempts"] = session.get("password_attempts", 0) + 1
            if session["password_attempts"] >= MAX_PASSWORD_ATTEMPTS:
                session.clear()
                flash("Too many incorrect attempts. Please sign in again.", "error")
                return redirect(url_for("login"))
            error = "Your current password is incorrect."
        elif len(new) < MIN_PASSWORD_LENGTH:
            error = f"New password must be at least {MIN_PASSWORD_LENGTH} characters."
        elif new != confirm:
            error = "New passwords do not match."
        elif new == current:
            error = "New password must be different from your current password."
        else:
            conn = get_db_connection()
            try:
                cur = conn.cursor()
                cur.execute("UPDATE users SET hashed_password = %s, must_change_password = 0 WHERE id = %s",
                            (hash_password(new), g.user["id"]))  # bcrypt cost 12
                conn.commit()
            finally:
                conn.close()
            # Fresh session holding only the user id (start_session), which also drops the
            # attempt counter and the old CSRF token. Then back to the user's dashboard.
            response = start_session(g.user)
            flash("Your password has been changed.", "success")
            return response
        flash(error, "error")
        return render_template("change_password.html", forced=forced), 400
    return render_template("change_password.html", forced=forced)


# ---------- Grade views (visibility rules live in grade_records.py) ----------

def log_views_or_abort(records):
    """Writes one GRADE_VIEW entry per record about to be shown (D3). If the log write
    fails, the page is not shown (D9). Only the fact is logged, never record values."""
    try:
        log_views(g.user["id"], records)
    except Exception:
        app.logger.exception("Audit log write failed; page not shown")
        abort(500)


def list_filters():
    """Reads ?course=, ?q= (student ID prefix) and ?page= from the query string."""
    course = request.args.get("course", "").strip() or None
    q = request.args.get("q", "").strip()
    q = q if STUDENT_PREFIX_RE.match(q) else None
    page = request.args.get("page", "1")
    page = int(page) if page.isdigit() and int(page) > 0 else 1
    return course, q, page


def pager(page, total):
    pages = max(1, math.ceil(total / PAGE_SIZE))
    return {"page": page, "pages": pages, "total": total,
            "first": (page - 1) * PAGE_SIZE + 1 if total else 0,
            "last": min(page * PAGE_SIZE, total)}


@app.route('/student')
@role_required("student")
def student_dashboard():
    grades = student_grades(g.user["student_id"])
    log_views_or_abort(grades)
    return render_template("student_dashboard.html", grades=grades)


@app.route('/lecturer')
@role_required("lecturer")
def lecturer_dashboard():
    courses = lecturer_courses(g.user["id"])
    course, q, page = list_filters()
    if course and course not in {c["course_code"] for c in courses}:
        abort(404)
    grades, total = lecturer_grades(g.user["id"], course, q, page)
    log_views_or_abort(grades)
    return render_template("lecturer_dashboard.html", courses=courses, grades=grades,
                           course=course, q=q or "", pager=pager(page, total))


@app.route('/admin')
@role_required("admin")
def admin_dashboard():
    course, q, page = list_filters()
    grades, total = admin_grades(course, q, page)
    log_views_or_abort(grades)
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT course_code, course_name, intake FROM courses ORDER BY course_code")
        courses = cur.fetchall()
    finally:
        conn.close()
    return render_template("admin_dashboard.html", courses=courses, grades=grades,
                           course=course, q=q or "", pager=pager(page, total))


@app.route('/grades/<int:grade_id>')
@role_required("admin", "lecturer", "student")
def view_grade(grade_id):
    """One record, per the caller's visibility rules. Out of scope looks the same as missing."""
    grade = grade_for_user(g.user, grade_id)
    if grade is None:
        abort(404)
    log_views_or_abort([grade])
    return render_template("grade_detail.html", grade=grade)


# ---------- Lecturer: create / edit (no delete, by design) ----------

def parse_score(raw, label, errors, required):
    raw = (raw or "").strip()
    if not raw:
        if required:
            errors.append(f"{label} is required.")
        return None
    try:
        value = Decimal(raw)
    except InvalidOperation:
        value = None
    if value is None or not value.is_finite() or not (0 <= value <= 100):
        errors.append(f"{label} must be a number from 0 to 100.")
        return None
    return value


def parse_grade_form(form):
    """Returns (payload {"mark","grade"} or None, errors, raw values to refill the form)."""
    raw = {"ca": form.get("ca", ""), "fa": form.get("fa", ""),
           "withdrawn": form.get("withdrawn") == "1"}
    errors = []
    if raw["withdrawn"]:
        return compute_grade(None, None, True), errors, raw
    ca = parse_score(raw["ca"], "CA", errors, required=True)
    fa = parse_score(raw["fa"], "FA", errors, required=False)
    if errors:
        return None, errors, raw
    return compute_grade(ca, fa, False), errors, raw


@app.route('/lecturer/grades/new', methods=["GET", "POST"])
@role_required("lecturer")
def create_grade_record():
    courses = lecturer_courses(g.user["id"])
    form = {"student_id": "", "course_code": request.args.get("course", ""),
            "ca": "", "fa": "", "withdrawn": False}
    if request.method == "POST":
        payload, errors, raw = parse_grade_form(request.form)
        form = {"student_id": request.form.get("student_id", "").strip(),
                "course_code": request.form.get("course_code", ""), **raw}
        if not STUDENT_ID_RE.match(form["student_id"]):
            errors.append("Student ID must be in the format yyyymm-nnnnnn.")
        if not lecturer_can_access(g.user["id"], form["course_code"]):
            errors.append("Choose one of your assigned courses.")
        if not errors:
            grade_id = create_grade(form["student_id"], form["course_code"], payload, g.user["id"])
            if grade_id is None:
                errors.append("This student already has a record for this course — edit it instead.")
            else:
                flash(f"Saved {form['student_id']} {form['course_code']}: "
                      f"{payload['grade']}" + (f" ({payload['mark']})" if payload["mark"] is not None else ""),
                      "success")
                return redirect(url_for("lecturer_dashboard", course=form["course_code"]))
        for e in errors:
            flash(e, "error")
        return render_template("grade_form.html", mode="create", courses=courses, form=form), 400
    return render_template("grade_form.html", mode="create", courses=courses, form=form)


@app.route('/lecturer/grades/<int:grade_id>/edit', methods=["GET", "POST"])
@role_required("lecturer")
def edit_grade_record(grade_id):
    grade = grade_for_user(g.user, grade_id)  # None when outside this lecturer's assignments
    if grade is None:
        abort(404)
    if grade["integrity_error"]:
        # Re-encrypting would overwrite the evidence of tampering; leave it for investigation.
        flash("This record failed its integrity check and can't be edited. Report it to an administrator.",
              "error")
        return redirect(url_for("lecturer_dashboard", course=grade["course_code"]))
    form = {"ca": "", "fa": "", "withdrawn": grade["grade"] == "W"}
    if request.method == "POST":
        payload, errors, form = parse_grade_form(request.form)
        if not errors:
            if not update_grade(grade_id, grade["student_id"], grade["course_code"], payload, g.user["id"]):
                # The UPDATE matched no row (the record changed or vanished after this form loaded
                # it): nothing was saved or logged, so don't report success.
                flash("The record could not be updated. Reload the page and try again.", "error")
                return redirect(url_for("lecturer_dashboard", course=grade["course_code"]))
            flash(f"Updated {grade['student_id']} {grade['course_code']}: {grade['grade']} → "
                  f"{payload['grade']}" + (f" ({payload['mark']})" if payload["mark"] is not None else ""),
                  "success")
            return redirect(url_for("lecturer_dashboard", course=grade["course_code"]))
        for e in errors:
            flash(e, "error")
        log_views_or_abort([grade])  # the re-shown form displays the decrypted current mark/grade
        return render_template("grade_form.html", mode="edit", grade=grade, form=form), 400
    log_views_or_abort([grade])  # GET: the form shows the decrypted current mark/grade (D3)
    return render_template("grade_form.html", mode="edit", grade=grade, form=form)


# ---------- Admin: accounts ----------

@app.route('/admin/accounts')
@role_required("admin")
def admin_accounts():
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("""SELECT id, email, role, student_id, mfa_secret IS NOT NULL AS mfa_enrolled,
                              created_at
                       FROM users ORDER BY role, email""")
        accounts = cur.fetchall()
    finally:
        conn.close()
    return render_template("admin_accounts.html", accounts=accounts)


# ---------- Admin: account creation (no self-service sign-up) ----------

@app.route('/admin/accounts/new', methods=["GET", "POST"])
@role_required("admin")
def admin_add_account():
    form = {"email": "", "role": "", "student_id": ""}
    if request.method == "POST":
        form = {
            "email": request.form.get("email", "").strip().lower(),
            "role": request.form.get("role", ""),
            "student_id": request.form.get("student_id", "").strip(),
        }
        password = request.form.get("password", "")
        errors = []

        if not EMAIL_RE.match(form["email"]):
            errors.append("Enter a valid email address.")
        if form["role"] not in DASHBOARDS:
            errors.append("Select a role.")
        if len(password) < MIN_PASSWORD_LENGTH:
            errors.append(f"Initial password must be at least {MIN_PASSWORD_LENGTH} characters.")
        elif password != request.form.get("password_confirm", ""):
            errors.append("Passwords do not match.")
        if form["role"] == "student":
            if not STUDENT_ID_RE.match(form["student_id"]):
                errors.append("Student ID must be in the format yyyymm-nnnnnn.")
        else:
            form["student_id"] = ""  # only students carry a student_id

        conn = get_db_connection()
        try:
            cur = conn.cursor()
            if not errors:
                cur.execute("SELECT 1 FROM users WHERE email = %s", (form["email"],))
                if cur.fetchone():
                    errors.append("An account with this email already exists.")
                if form["student_id"]:
                    cur.execute("SELECT 1 FROM users WHERE student_id = %s", (form["student_id"],))
                    if cur.fetchone():
                        errors.append("This student ID already has an account.")
            if not errors:
                # D11: an Admin-created account must change this initial password at first login.
                cur.execute(
                    """INSERT INTO users (email, hashed_password, role, student_id, must_change_password)
                       VALUES (%s, %s, %s, %s, 1)""",
                    (form["email"], hash_password(password), form["role"], form["student_id"] or None),
                )
                conn.commit()
        finally:
            conn.close()

        if not errors:
            flash(f"Account created for {form['email']} ({form['role']}).", "success")
            return redirect(url_for("admin_accounts"))
        for e in errors:
            flash(e, "error")
        return render_template("admin_add_account.html", form=form), 400

    return render_template("admin_add_account.html", form=form)


# ---------- Admin: AES key rotation (FYP2 step 5.5; the work is done in rotation.py) ----------

def recent_key_rotations(limit=5):
    """The newest KEY_ROTATE audit entries with the Admin's email, newest first."""
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("""SELECT a.timestamp, u.email
                       FROM audit_log a JOIN users u ON u.id = a.user_id
                       WHERE a.action = 'KEY_ROTATE'
                       ORDER BY a.id DESC
                       LIMIT %s""", (limit,))
        return cur.fetchall()
    finally:
        conn.close()


@app.route('/admin/key-rotation', methods=["GET", "POST"])
@role_required("admin")
def admin_key_rotation():
    if request.method == "POST":
        # Checked on the server too: the browser's "required" tick box can be bypassed.
        if request.form.get("confirm") != "1":
            flash("Tick the confirmation box to rotate the key.", "error")
            return render_template("admin_key_rotation.html", rotations=recent_key_rotations()), 400
        try:
            counts = rotation.rotate_key(g.user["id"])
        except rotation.KeyFileNotReplacedError as e:
            # After the commit: the database is already on the new key. Shown loudly.
            app.logger.critical("Key rotation committed but the key file was not replaced")
            flash(str(e), "error")
            return render_template("admin_key_rotation.html", rotations=recent_key_rotations()), 500
        except rotation.RotationError as e:
            # Before the commit: nothing changed. Messages carry record ids only, never values.
            flash(f"Key rotation failed and nothing was changed. {e}", "error")
            return render_template("admin_key_rotation.html", rotations=recent_key_rotations()), 500
        except Exception:
            app.logger.exception("Key rotation failed")
            flash("Key rotation failed and nothing was changed.", "error")
            return render_template("admin_key_rotation.html", rotations=recent_key_rotations()), 500
        flash(f"Key rotated. {counts['grades']:,} grade records and {counts['mfa']:,} MFA secrets "
              "were re-encrypted under the new key.", "success")
        return redirect(url_for("admin_key_rotation"))
    return render_template("admin_key_rotation.html", rotations=recent_key_rotations())


# ---------- Admin: tamper verification (FYP2 Phase 7; the work is done in verify.py) ----------

@app.route('/admin/verify', methods=["GET", "POST"])
@role_required("admin")
def admin_verify():
    """GET shows the page only. Verification runs only on the POST from the button
    (CSRF-checked by check_csrf). Read-only, and not written to audit_log (D2)."""
    if request.method == "GET":
        return render_template("admin_verify.html", result=None)
    result = verify.verify_all()
    if result["status"] == "ERROR":
        # The error code only: no library message, so no value can reach the log (D5).
        app.logger.error("Verification could not complete: %s (%s)", result["error"], result["error_type"])
        return render_template("admin_verify.html", result=result,
                               reasons=verify.REASONS, errors=verify.ERRORS), 500
    return render_template("admin_verify.html", result=result,
                           reasons=verify.REASONS, errors=verify.ERRORS)


# ---------- Admin: signed audit report (FYP2 Phase 7.3; the work is done in report.py) ----------

@app.route('/admin/report', methods=["GET", "POST"])
@role_required("admin")
def admin_report():
    """GET shows the page only. POST (CSRF-checked) runs verification, writes the PDF and signs
    it. Not written to audit_log (D2). No key or a signing error means no report (D9)."""
    created = None
    if request.method == "POST":
        try:
            created = report.generate_report(g.user["email"])
        except report.ReportError as e:
            flash(f"No report was created. {e}", "error")
            return render_template("admin_report.html", created=None, reports=report.recent_reports()), 500
        except Exception as e:
            app.logger.error("Report generation failed: %s", type(e).__name__)  # class name only
            flash("No report was created. An unexpected error stopped it.", "error")
            return render_template("admin_report.html", created=None, reports=report.recent_reports()), 500
    return render_template("admin_report.html", created=created, reports=report.recent_reports())


@app.route('/admin/report/files/<filename>')
@role_required("admin")
def admin_report_file(filename):
    """Downloads one report file. Only names matching report.FILE_RE are served (else 404)."""
    if not report.is_report_file(filename):
        abort(404)
    return send_from_directory(report.REPORT_DIR, filename, as_attachment=True)


@app.errorhandler(403)
def forbidden(e):
    return render_template("error.html", code=403,
                           message="You don't have permission to view this page."), 403


@app.errorhandler(404)
def not_found(e):
    return render_template("error.html", code=404, message="Page not found."), 404


if __name__ == '__main__':
    # Werkzeug's per-request access log ('"GET /login HTTP/1.1" 200 -') is INFO level.
    # Pin it explicitly so a root-logger configuration elsewhere (WARNING by default)
    # can never hide it while the dev server runs.
    logging.getLogger("werkzeug").setLevel(logging.INFO)
    app.run(debug=True)
