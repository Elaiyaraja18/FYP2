"""
Signed PDF audit report (FYP2 Phase 7.3; decisions D4, D5, D9).

generate_report(admin_email):
  1. Loads the system's RSA-2048 private key (keys/rsa_private.pem, read-only, unlocked with
     RSA_PASSPHRASE). If that fails nothing else happens: no verification, no files (D9).
  2. Runs verify.verify_all() now, so a report never records a stale result.
  3. Copies ONLY the fields in REPORT_FIELDS out of the result (D5: ids, reason codes, counts,
     times, the Admin's email and the newest log entry's id and hash; never a mark, grade,
     plaintext, key or ciphertext) and renders the PDF in memory with reportlab.
  4. Signs SHA-256(PDF bytes) with RSA-PSS (D4: a detached signature; PAdES would need
     libraries outside the stack), then checks the signature with the PUBLIC key.
  5. Writes reports/<name>.pdf and reports/<name>.pdf.sig (git-ignored): to temporary names
     first, then renamed, the .sig before the .pdf. On any failure both are removed, so an
     unsigned PDF is never left looking like a signed one.
A FAIL or COULD NOT COMPLETE result still gives a signed report: it records that run.
Report generation is not written to audit_log (D2). Old reports are kept as evidence; the
system never deletes them.

Key: the SAME RSA-2048 pair that wraps the AES key (the workflow's "system's key"). Trade-off
for Chapter 4: one key doing two jobs (key wrapping and signing). AES key rotation does not
change this pair, so old reports stay verifiable. Check a report offline with
scripts/verify_report.py (public key only).
"""
import os
import re
from datetime import datetime
from io import BytesIO
from xml.sax.saxutils import escape

from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss
from reportlab.lib import colors
from reportlab.lib.enums import TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas
from reportlab.platypus import (CondPageBreak, Flowable, HRFlowable, Paragraph, SimpleDocTemplate,
                                Spacer, Table, TableStyle)

import crypto_utils
import verify
from audit import TS_FORMAT

ROOT = os.path.dirname(os.path.abspath(__file__))
REPORT_DIR = os.path.join(ROOT, "reports")
SYSTEM_NAME = "RBHE Secure Grading System"
TITLE = "Integrity Audit Report"
FILE_RE = re.compile(r"^audit_report_(\d{8})-(\d{6})-\d{6}\.pdf(\.sig)?$")
RECENT_LIMIT = 10

# The ONLY fields the PDF builder receives (D5). Checked by tests/test_report.py.
REPORT_FIELDS = {
    "system_name", "title", "file_name", "generated_at", "generated_by",
    "status", "status_text", "error_code", "error_text", "started_at", "finished_at",
    "entries_checked", "grades_checked", "problem_count", "first_broken_entry_id",
    "last_entry_id", "last_entry_hash", "problems_by_reason", "problems", "problems_truncated",
}
PROBLEM_FIELDS = {"type", "id", "reason"}
REASON_FIELDS = {"code", "meaning", "count"}

# Result box: same colours as the app's alert classes (static/style.css): success, error, info.
STATUS_COLOURS = {"PASS": ("#dcfce7", "#166534"), "FAIL": ("#fee2e2", "#b91c1c"),
                  "ERROR": ("#fef3c7", "#92400e")}
# Everything else: a restrained navy and grey palette.
NAVY = colors.HexColor("#1f2a44")
INK = colors.HexColor("#1f2937")
GREY = colors.HexColor("#6b7280")
RULE = colors.HexColor("#d1d5db")
HEADER_BG = colors.HexColor("#e5e7eb")
LABEL_BG = colors.HexColor("#f3f4f6")
CODE_BG = colors.HexColor("#f3f4f6")
PAGE_WIDTH = A4[0]
MARGIN = 20 * mm
CONTENT_WIDTH = PAGE_WIDTH - 2 * MARGIN  # 170 mm
PADDING = [("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
           ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6)]

# Section 2 of every report: fixed text.
CHECKS = (
    "The audit-log hash chain.",
    "Every grade record decrypts and passes its integrity (GCM) check.",
    "Every grade record matches its last logged create, edit or seed entry.",
    "Every logged grade record still exists.",
)


class ReportError(Exception):
    """No report was created. Messages are fixed strings: no library text, no values."""


# ---------- Keys (read-only; nothing in keys/ is ever written here) ----------

def _load_private_key():
    try:
        with open(crypto_utils.PRIVATE_KEY_PATH, "rb") as f:
            return RSA.import_key(f.read(), passphrase=crypto_utils.rsa_passphrase())
    except Exception as e:
        raise ReportError("The signing key could not be loaded.") from e


def _load_public_key():
    try:
        with open(crypto_utils.PUBLIC_KEY_PATH, "rb") as f:
            return RSA.import_key(f.read())
    except Exception as e:
        raise ReportError("The public key could not be loaded.") from e


# ---------- Step 3: data for the PDF ----------

def status_text(status, problem_count):
    if status == "PASS":
        return "PASS: all checks passed."
    if status == "FAIL":
        return f"FAIL: {problem_count:,} problem{'' if problem_count == 1 else 's'} found."
    return "COULD NOT COMPLETE: this is not a pass."


def build_report_data(result, admin_email, generated_at, file_name):
    """Copies only REPORT_FIELDS out of a verify_all() result. Anything else in `result` is
    ignored, so a new field there can never reach the PDF by accident."""
    return {
        "system_name": SYSTEM_NAME,
        "title": TITLE,
        "file_name": file_name,
        "generated_at": generated_at,
        "generated_by": admin_email,
        "status": result["status"],
        "status_text": status_text(result["status"], result["problem_count"]),
        "error_code": result["error"],
        "error_text": verify.ERRORS.get(result["error"]) if result["error"] else None,
        "started_at": result["started_at"],
        "finished_at": result["finished_at"],
        "entries_checked": result["entries_checked"],
        "grades_checked": result["grades_checked"],
        "problem_count": result["problem_count"],
        "first_broken_entry_id": result["first_broken_entry_id"],
        "last_entry_id": result["last_entry_id"],
        "last_entry_hash": result["last_entry_hash"],
        "problems_by_reason": [{"code": code, "meaning": verify.REASONS.get(code, ""), "count": count}
                               for code, count in sorted(result["problems_by_reason"].items())],
        "problems": [{"type": "Log entry" if p["kind"] == "entry" else "Grade record",
                      "id": p["id"], "reason": p["reason"]} for p in result["problems"]],
        "problems_truncated": result["problems_truncated"],
    }


# ---------- Step 3: the PDF (layout only; the content comes from `data` = REPORT_FIELDS) ----------

class _NumberedCanvas(canvas.Canvas):
    """Draws the footer "Page X of Y" on every page. Y is only known at the end, so each page is
    kept until save() (the standard reportlab pattern for total page counts)."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_pages = []

    def showPage(self):
        self._saved_pages.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._saved_pages)
        for page in self._saved_pages:
            self.__dict__.update(page)
            self._draw_footer(total)
            super().showPage()
        super().save()

    def _draw_footer(self, total):
        self.saveState()
        self.setStrokeColor(RULE)
        self.setLineWidth(0.5)
        self.line(MARGIN, 15 * mm, PAGE_WIDTH - MARGIN, 15 * mm)
        self.setFont("Helvetica", 8)
        self.setFillColor(GREY)
        self.drawString(MARGIN, 10 * mm, f"{SYSTEM_NAME} · {TITLE} · Page {self._pageNumber} of {total}")
        self.restoreState()


def render_pdf(data):
    """The report as PDF bytes, built in memory from `data` (REPORT_FIELDS) only."""
    base = getSampleStyleSheet()["BodyText"]
    text = ParagraphStyle("text", parent=base, fontName="Helvetica", fontSize=9.5, leading=13,
                          textColor=INK, spaceBefore=0, spaceAfter=3)
    cell = ParagraphStyle("cell", parent=text, fontSize=9, leading=11.5, spaceAfter=0)
    cell_right = ParagraphStyle("cell_right", parent=cell, alignment=TA_RIGHT)
    label = ParagraphStyle("label", parent=cell, fontName="Helvetica-Bold")
    head = ParagraphStyle("head", parent=cell, fontName="Helvetica-Bold", textColor=NAVY)
    head_right = ParagraphStyle("head_right", parent=head, alignment=TA_RIGHT)
    mono = ParagraphStyle("mono", parent=cell, fontName="Courier", fontSize=8, leading=10.5)
    section = ParagraphStyle("section", parent=text, fontName="Helvetica-Bold", fontSize=12,
                             leading=15, textColor=NAVY, spaceBefore=8, spaceAfter=0)
    subhead = ParagraphStyle("subhead", parent=text, fontName="Helvetica-Bold", textColor=NAVY,
                             spaceBefore=4, spaceAfter=3)
    bullet = ParagraphStyle("bullet", parent=text, leftIndent=12, bulletIndent=2, spaceAfter=1)
    band_title = ParagraphStyle("band_title", parent=text, fontName="Helvetica-Bold", fontSize=17,
                                leading=21, textColor=colors.white)
    band_sub = ParagraphStyle("band_sub", parent=text, fontSize=11.5, leading=14,
                              textColor=colors.HexColor("#cbd5e1"))

    def p(value, style=cell):
        return Paragraph(escape(str(value)), style)

    def heading(number, title):
        # Start a new page rather than leave a heading alone at the bottom of one.
        return [CondPageBreak(30 * mm), p(f"{number}. {title}", section),
                HRFlowable(width="100%", thickness=0.6, color=NAVY, spaceBefore=2, spaceAfter=6)]

    def key_value(rows):
        """Label / value table with ruled lines between rows."""
        t = Table([[p(k, label), v if isinstance(v, Flowable) else p(v)] for k, v in rows],
                  colWidths=[55 * mm, CONTENT_WIDTH - 55 * mm])
        t.setStyle(TableStyle([
            ("LINEABOVE", (0, 0), (-1, 0), 0.8, NAVY),
            ("LINEBELOW", (0, 0), (-1, -2), 0.4, RULE),
            ("LINEBELOW", (0, -1), (-1, -1), 0.8, NAVY),
            ("BACKGROUND", (0, 0), (0, -1), LABEL_BG),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            *PADDING,
        ]))
        return t

    def grid(header, rows, widths, right=()):
        """Shaded header row (repeated on every page), thin borders, numeric columns right-aligned."""
        body = [[p(h, head_right if i in right else head) for i, h in enumerate(header)]]
        body += [[p(v, cell_right if i in right else cell) for i, v in enumerate(row)] for row in rows]
        t = Table(body, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.4, RULE),
            ("BACKGROUND", (0, 0), (-1, 0), HEADER_BG),
            ("LINEBELOW", (0, 0), (-1, 0), 0.8, NAVY),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            *PADDING,
        ]))
        return t

    status = data["status"]

    # Title block: a dark header band.
    band = Table([[p(SYSTEM_NAME, band_title)], [p(TITLE, band_sub)]], colWidths=[CONTENT_WIDTH])
    band.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), NAVY),
        ("LEFTPADDING", (0, 0), (-1, -1), 12),
        ("TOPPADDING", (0, 0), (-1, 0), 12), ("BOTTOMPADDING", (0, 0), (-1, 0), 2),
        ("TOPPADDING", (0, 1), (-1, 1), 0), ("BOTTOMPADDING", (0, 1), (-1, 1), 12),
    ]))
    story = [band, Spacer(1, 5 * mm), p("Document details", subhead),
             key_value([("Report file", data["file_name"]),
                        ("Generated at", data["generated_at"]),
                        ("Generated by", data["generated_by"]),
                        ("Verification started", data["started_at"]),
                        ("Verification finished", data["finished_at"] or "")])]

    # 1. Result and summary
    bg, fg = STATUS_COLOURS[status]
    box_text = ParagraphStyle("box", parent=text, fontName="Helvetica-Bold", fontSize=12,
                              leading=15, textColor=colors.HexColor(fg))
    lines = [p(data["status_text"], box_text)]
    if status == "ERROR":
        lines.append(p(f"{data['error_text']} ({data['error_code']})", text))
    box = Table([[lines]], colWidths=[CONTENT_WIDTH])
    box.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(bg)),
        ("LINEBEFORE", (0, 0), (0, -1), 4, colors.HexColor(fg)),
        ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("LEFTPADDING", (0, 0), (-1, -1), 12),
    ]))
    summary = [("Log entries checked", f"{data['entries_checked']:,}"),
               ("Grade records checked", f"{data['grades_checked']:,}")]
    if status != "ERROR":
        first = data["first_broken_entry_id"]
        summary += [("Problems found", f"{data['problem_count']:,}"),
                    ("First broken log entry", "None" if first is None else f"#{first}")]
    last_id, last_hash = data["last_entry_id"], data["last_entry_hash"]
    summary += [("Newest log entry (chain head)", "Not available" if last_id is None else f"#{last_id}"),
                ("Newest entry hash", p(last_hash, mono) if last_hash else "Not available")]
    story += heading(1, "Result and summary") + [box, Spacer(1, 4 * mm), key_value(summary)]

    # 2. Checks included in this verification
    story += heading(2, "Checks included in this verification")
    story += [Paragraph(escape(line), bullet, bulletText="•") for line in CHECKS]

    # 3. Findings
    story += heading(3, "Findings")
    if status == "FAIL":
        listed = len(data["problems"])
        note = (f"Showing the first {listed:,} of {data['problem_count']:,} problem records."
                if data["problems_truncated"] else f"Showing all {listed:,} problem records.")
        story += [p("Problems by reason", subhead),
                  grid(["Reason code", "Meaning", "Count"],
                       [[r["code"], r["meaning"], f"{r['count']:,}"] for r in data["problems_by_reason"]],
                       [52 * mm, 100 * mm, 18 * mm], right={2}),
                  CondPageBreak(30 * mm), p("Problem records", subhead), p(note, text), Spacer(1, 2 * mm),
                  grid(["Type", "ID", "Reason code"],
                       [[r["type"], r["id"], r["reason"]] for r in data["problems"]],
                       [45 * mm, 25 * mm, 100 * mm], right={1})]
    elif status == "PASS":
        story.append(p("No problems were found.", text))
    else:
        story.append(p("Verification did not complete, so there are no findings. See section 1.", text))

    # 4. Known limitation
    story += heading(4, "Known limitation")
    limitation = ("A change to only the newest audit-log entry cannot be detected, because no later "
                  "entry links to it.")
    if last_id is not None:  # no chain head (COULD NOT COMPLETE): first sentence only
        limitation += (" The chain head above helps here: if a later check finds that entry "
                       f"#{last_id} has a different hash or is missing, the log was altered after "
                       "this report was signed.")
    story.append(p(limitation, text))

    # 5. How to verify this report
    command = Table([[p(f"python scripts/verify_report.py reports/{data['file_name']} "
                        f"reports/{data['file_name']}.sig", mono)]],
                    colWidths=[CONTENT_WIDTH])
    command.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), CODE_BG),
                                 ("BOX", (0, 0), (-1, -1), 0.4, RULE), *PADDING]))
    story += heading(5, "How to verify this report")
    story += [p("This PDF is signed with the system's RSA-2048 key (RSA-PSS, SHA-256); the signature is in "
                "a separate .sig file. The system saves both files in its reports folder. From the project "
                "folder, run (as one line):", text),
              Spacer(1, 2 * mm), command, Spacer(1, 2 * mm),
              p("If you moved the files elsewhere, use their full paths instead.", text),
              p("It prints VALID, or INVALID if either file was changed. It needs only the public key: "
                "no database or passphrase.", text)]

    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=MARGIN, rightMargin=MARGIN,
                            topMargin=15 * mm, bottomMargin=22 * mm,
                            title=f"{SYSTEM_NAME} - {TITLE}", author=SYSTEM_NAME)
    doc.build(story, canvasmaker=_NumberedCanvas)
    return buf.getvalue()


# ---------- Steps 4-5: sign and save ----------

def _save_pair(pdf_name, pdf_bytes, sig_name, signature):
    """Temporary names first, then renamed: the .sig before the .pdf, so a PDF never appears
    without its signature. On any failure, every file of this pair is removed."""
    os.makedirs(REPORT_DIR, exist_ok=True)
    pdf_path, sig_path = os.path.join(REPORT_DIR, pdf_name), os.path.join(REPORT_DIR, sig_name)
    all_paths = [pdf_path + ".tmp", sig_path + ".tmp", sig_path, pdf_path]
    try:
        with open(pdf_path + ".tmp", "wb") as f:
            f.write(pdf_bytes)
        with open(sig_path + ".tmp", "wb") as f:
            f.write(signature)
        os.replace(sig_path + ".tmp", sig_path)
        os.replace(pdf_path + ".tmp", pdf_path)
    except Exception as e:
        for path in all_paths:
            if os.path.exists(path):
                os.remove(path)
        raise ReportError("The report files could not be saved.") from e


def generate_report(admin_email):
    """Returns {"pdf", "sig", "status", "problem_count"}. Raises ReportError if no report was
    created. See the module docstring for the steps."""
    private_key = _load_private_key()  # 1. no key: stop before anything runs (D9)
    public_key = _load_public_key()

    result = verify.verify_all()  # 2. a fresh run

    now = datetime.now()
    name = f"audit_report_{now:%Y%m%d-%H%M%S-%f}"
    pdf_name, sig_name = f"{name}.pdf", f"{name}.pdf.sig"
    pdf_bytes = render_pdf(build_report_data(result, admin_email, now.strftime(TS_FORMAT), pdf_name))  # 3

    try:  # 4. sign, then prove the signature checks out with the public key
        signature = pss.new(private_key).sign(SHA256.new(pdf_bytes))
        pss.new(public_key).verify(SHA256.new(pdf_bytes), signature)
    except Exception as e:
        raise ReportError("The report could not be signed.") from e

    _save_pair(pdf_name, pdf_bytes, sig_name, signature)  # 5
    return {"pdf": pdf_name, "sig": sig_name, "status": result["status"],
            "problem_count": result["problem_count"]}


# ---------- Listing and download checks (for app.py) ----------

def is_report_file(name):
    return bool(FILE_RE.match(name))


def recent_reports(limit=RECENT_LIMIT):
    """The newest report PDFs that have their .sig beside them, newest first."""
    if not os.path.isdir(REPORT_DIR):
        return []
    reports = []
    for name in sorted(os.listdir(REPORT_DIR), reverse=True):
        m = FILE_RE.match(name)
        if m and not m.group(3) and os.path.exists(os.path.join(REPORT_DIR, name + ".sig")):
            day, time = m.group(1), m.group(2)
            reports.append({"pdf": name, "sig": name + ".sig",
                            "generated": f"{day[:4]}-{day[4:6]}-{day[6:]} {time[:2]}:{time[2:4]}:{time[4:]}"})
            if len(reports) == limit:
                break
    return reports
