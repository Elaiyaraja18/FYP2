"""
Grade record access, applying the project's per-role visibility rules:
  Student  -> own records only (users.student_id), decrypted
  Lecturer -> records whose course is in their lecturer_assignments, decrypted
  Admin    -> all records, mark/grade masked; encrypted columns are never even selected
Out-of-scope records are filtered in SQL, so they are never returned. Every function
returns plain dicts built field by field: ciphertext/nonce/tag never leave this module.
No delete function exists, by design.
Creates and edits write their audit entry in the SAME transaction as the grade (D9).
"""
from audit import log_action
from crypto_utils import data_hash, decrypt_field, encrypt_field, grade_context
from db import get_db_connection
from grading import describe

PAGE_SIZE = 50
MASK = "••••"

_BASE_SELECT = """SELECT g.id, g.student_id, g.course_code, c.course_name, c.intake, c.credits,
                         g.encrypted_grade, g.nonce, g.tag
                  FROM grades g JOIN courses c ON c.course_code = g.course_code"""


def _decrypted(row):
    record = {
        "id": row["id"], "student_id": row["student_id"], "course_code": row["course_code"],
        "course_name": row["course_name"], "intake": row["intake"], "credits": row["credits"],
    }
    try:
        payload = decrypt_field(row["encrypted_grade"], row["nonce"], row["tag"],
                                grade_context(row["student_id"], row["course_code"]))
    except ValueError:
        # GCM authentication failed: the stored ciphertext/nonce/tag were altered, or copied
        # from another row. Show the row as unreadable rather than failing the whole page.
        return {**record, "mark": None, "grade": "—", "grade_point": None,
                "result": "Integrity check failed", "integrity_error": True}
    return {**record, "mark": payload["mark"], "grade": payload["grade"],
            **describe(payload["grade"]), "integrity_error": False}


def _masked(row):
    return {
        "id": row["id"], "student_id": row["student_id"], "course_code": row["course_code"],
        "course_name": row["course_name"], "intake": row["intake"], "credits": row["credits"],
        "mark": MASK, "grade": MASK,
    }


def _query(sql, args):
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute(sql, args)
        return cur.fetchall()
    finally:
        conn.close()


def _filters(course, student_prefix):
    clauses, args = [], []
    if course:
        clauses.append("g.course_code = %s")
        args.append(course)
    if student_prefix:
        clauses.append("g.student_id LIKE %s")
        args.append(student_prefix + "%")
    return clauses, args


def student_grades(student_id):
    if not student_id:
        return []
    rows = _query(_BASE_SELECT + " WHERE g.student_id = %s ORDER BY c.intake, g.course_code",
                  (student_id,))
    return [_decrypted(r) for r in rows]


def lecturer_grades(lecturer_id, course=None, student_prefix=None, page=1):
    """One page of records in the lecturer's assigned courses. Returns (rows, total)."""
    scope = " JOIN lecturer_assignments la ON la.course_code = g.course_code AND la.lecturer_id = %s"
    clauses, args = _filters(course, student_prefix)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    total = _query("SELECT COUNT(*) AS n FROM grades g" + scope + where, (lecturer_id, *args))[0]["n"]
    rows = _query(
        _BASE_SELECT + scope + where + " ORDER BY g.course_code, g.student_id LIMIT %s OFFSET %s",
        (lecturer_id, *args, PAGE_SIZE, (page - 1) * PAGE_SIZE),
    )
    return [_decrypted(r) for r in rows], total


def admin_grades(course=None, student_prefix=None, page=1):
    """One page of ALL records, masked. Encrypted columns are not selected. Returns (rows, total)."""
    clauses, args = _filters(course, student_prefix)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    total = _query("SELECT COUNT(*) AS n FROM grades g" + where, tuple(args))[0]["n"]
    rows = _query(
        """SELECT g.id, g.student_id, g.course_code, c.course_name, c.intake, c.credits
           FROM grades g JOIN courses c ON c.course_code = g.course_code""" + where +
        " ORDER BY g.id LIMIT %s OFFSET %s",
        (*args, PAGE_SIZE, (page - 1) * PAGE_SIZE),
    )
    return [_masked(r) for r in rows], total


def grade_for_user(user, grade_id):
    """A single record as `user` may see it, or None if it's outside their scope (or missing)."""
    if user["role"] == "admin":
        rows = _query("""SELECT g.id, g.student_id, g.course_code, c.course_name, c.intake, c.credits
                         FROM grades g JOIN courses c ON c.course_code = g.course_code
                         WHERE g.id = %s""", (grade_id,))
        return _masked(rows[0]) if rows else None
    if user["role"] == "lecturer":
        rows = _query(_BASE_SELECT + """ JOIN lecturer_assignments la
                         ON la.course_code = g.course_code AND la.lecturer_id = %s
                         WHERE g.id = %s""", (user["id"], grade_id))
    elif user["role"] == "student" and user["student_id"]:
        rows = _query(_BASE_SELECT + " WHERE g.id = %s AND g.student_id = %s",
                      (grade_id, user["student_id"]))
    else:
        rows = []
    return _decrypted(rows[0]) if rows else None


def _encrypted_columns(student_id, course_code, payload):
    ciphertext, nonce, tag = encrypt_field(payload, grade_context(student_id, course_code))
    return ciphertext, nonce, tag, data_hash(payload)


def insert_grade(cur, student_id, course_code, payload):
    """Encrypts payload {"mark","grade"} and inserts it using the caller's cursor/transaction."""
    cur.execute(
        """INSERT INTO grades (student_id, course_code, encrypted_grade, nonce, tag, data_hash)
           VALUES (%s, %s, %s, %s, %s, %s)""",
        (student_id, course_code, *_encrypted_columns(student_id, course_code, payload)),
    )
    return cur.lastrowid


def create_grade(student_id, course_code, payload, user_id):
    """Returns the new id, or None if this student already has a record for this course.
    The insert and its GRADE_CREATE entry commit together. If log_action raises, commit is
    never reached and closing the connection discards the insert (D9). No entry for a duplicate."""
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute("SELECT 1 FROM grades WHERE student_id = %s AND course_code = %s",
                    (student_id, course_code))
        if cur.fetchone():
            return None
        grade_id = insert_grade(cur, student_id, course_code, payload)
        log_action(cur, user_id, f"GRADE_CREATE:{grade_id}", data_hash(payload))
        conn.commit()
        return grade_id
    finally:
        conn.close()


def update_grade(grade_id, student_id, course_code, payload, user_id):
    """Re-encrypts the record with a fresh nonce and a new data_hash. The update and its
    GRADE_EDIT entry commit together (D9). No entry if no row was changed."""
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            """UPDATE grades SET encrypted_grade = %s, nonce = %s, tag = %s, data_hash = %s
               WHERE id = %s AND student_id = %s AND course_code = %s""",
            (*_encrypted_columns(student_id, course_code, payload), grade_id, student_id, course_code),
        )
        if cur.rowcount != 1:
            return False  # nothing changed, so nothing to log or commit
        log_action(cur, user_id, f"GRADE_EDIT:{grade_id}", data_hash(payload))
        conn.commit()
        return True
    finally:
        conn.close()
