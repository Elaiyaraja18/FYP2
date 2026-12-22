import hashlib
from functools import wraps

import bcrypt
from flask import abort, g, redirect, url_for

from db import get_db_connection

BCRYPT_COST = 12
BCRYPT_MAX_BYTES = 72
MFA_ROLES = ("admin", "lecturer")


def _password_bytes(password):
    """bcrypt only uses the first 72 bytes (and bcrypt 5 rejects longer input), so longer
    passwords are SHA-256 pre-hashed first. The hex digest is 64 bytes with no NUL bytes."""
    raw = password.encode("utf-8")
    if len(raw) > BCRYPT_MAX_BYTES:
        return hashlib.sha256(raw).hexdigest().encode("ascii")
    return raw


def hash_password(password):
    """Returns a bcrypt hash (cost 12) as a str, ready to store in users.hashed_password."""
    return bcrypt.hashpw(_password_bytes(password), bcrypt.gensalt(BCRYPT_COST)).decode("ascii")


# Used when the email doesn't exist, so a failed login takes the same time either way
# and response timing doesn't reveal which accounts exist.
_DUMMY_HASH = hash_password("timing-equaliser")


def check_password(password, hashed):
    """Verifies a password against a stored hash. Pass hashed=None for an unknown user."""
    if hashed is None:
        bcrypt.checkpw(_password_bytes(password), _DUMMY_HASH.encode("ascii"))
        return False
    return bcrypt.checkpw(_password_bytes(password), hashed.encode("ascii"))


def load_user(user_id):
    """Fetches the fields the app needs about a logged-in user (never the password hash)."""
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT id, email, role, student_id, must_change_password FROM users WHERE id = %s",
                    (user_id,))
        return cur.fetchone()
    finally:
        conn.close()


def login_required(view):
    """Allows the request only when a fully logged-in user (past MFA, if required) is in g.user."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def role_required(*roles):
    """Restricts a route to the given roles. Not logged in -> login page; wrong role -> 403."""
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.user is None:
                return redirect(url_for("login"))
            if g.user["role"] not in roles:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


# ---------- Scope checks ----------

def lecturer_courses(lecturer_id):
    """The courses (with name and intake) assigned to this lecturer via lecturer_assignments."""
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            """SELECT c.course_code, c.course_name, c.intake
               FROM lecturer_assignments la
               JOIN courses c ON c.course_code = la.course_code
               WHERE la.lecturer_id = %s
               ORDER BY c.course_code""",
            (lecturer_id,),
        )
        return cur.fetchall()
    finally:
        conn.close()


def lecturer_can_access(lecturer_id, course_code):
    """True only if this course is in the lecturer's own lecturer_assignments."""
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT 1 FROM lecturer_assignments WHERE lecturer_id = %s AND course_code = %s",
            (lecturer_id, course_code),
        )
        return cur.fetchone() is not None
    finally:
        conn.close()


def student_can_access(user, student_id):
    """True only if the record's student_id is the logged-in student's own."""
    return (user is not None and user["role"] == "student"
            and user["student_id"] is not None and user["student_id"] == student_id)
