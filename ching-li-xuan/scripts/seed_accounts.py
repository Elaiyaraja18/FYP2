"""
Seed script — courses, the 9 test accounts, and the test lecturers' course assignments.
Per docs/Dataset_Adaptation_Spec.md Sections 9-11. Re-runnable: existing courses are
updated in place, existing accounts are left untouched (their passwords are NOT reset).

Run from the project root:  python scripts/seed_accounts.py

Initial passwords for newly created accounts are random and appended to test_accounts.txt
(git-ignored). Passwords are stored in the database only as bcrypt hashes.
"""
import os
import secrets
import sys
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from auth import hash_password  # noqa: E402
from db import get_db_connection  # noqa: E402

CREDENTIALS_FILE = os.path.join(ROOT, "test_accounts.txt")
EMAIL_DOMAIN = "securegrade.test"

# ---------- Section 9: the 22 courses (code, name, level, credits, intake) ----------
COURSES = [
    ("BCS1513", "Programming Fundamentals", 1, 3, "201310"),
    ("BCS1523", "Discrete Mathematics", 1, 3, "201410"),
    ("BCS1534", "Computer Organisation", 1, 4, "201302"),
    ("BCS1543", "Introduction to Databases", 1, 3, "201310"),
    ("BCS1553", "Digital Logic Design", 1, 3, "201402"),
    ("BCS1563", "Mathematics for Computing", 1, 3, "201410"),
    ("BCS2513", "Data Structures and Algorithms", 2, 3, "201402"),
    ("BCS2524", "Operating Systems", 2, 4, "201410"),
    ("BCS2533", "Database Systems", 2, 3, "201302"),
    ("BCS2543", "Human-Computer Interaction", 2, 3, "201310"),
    ("BCS2553", "Software Requirements Engineering", 2, 3, "201402"),
    ("BCS2564", "Web Application Development", 2, 4, "201410"),
    ("BCS2573", "Probability and Statistics", 2, 3, "201310"),
    ("BCS2583", "Mobile Application Development", 2, 3, "201402"),
    ("BCS2593", "Information Security Fundamentals", 2, 3, "201410"),
    ("BCS3513", "Artificial Intelligence", 3, 3, "201302"),
    ("BCS3524", "Cloud Computing", 3, 4, "201310"),
    ("BCS3533", "Distributed Systems", 3, 3, "201402"),
    ("BCS3543", "Applied Cryptography", 3, 3, "201410"),
    ("BCS3553", "Data Mining", 3, 3, "201310"),
    ("BCS3563", "Parallel Computing", 3, 3, "201402"),
    ("BCS3573", "Compiler Design", 3, 3, "201410"),
]

# ---------- Section 11: the 9 test accounts ----------
# (email, role, student_id, section-10 assignments for lecturers)
ACCOUNTS = [
    (f"admin1@{EMAIL_DOMAIN}", "admin", None, []),
    (f"admin2@{EMAIL_DOMAIN}", "admin", None, []),
    (f"admin3@{EMAIL_DOMAIN}", "admin", None, []),
    (f"l01@{EMAIL_DOMAIN}", "lecturer", None, ["BCS1513", "BCS2564", "BCS3533"]),
    (f"l02@{EMAIL_DOMAIN}", "lecturer", None, ["BCS1553", "BCS2543", "BCS3543"]),
    (f"l03@{EMAIL_DOMAIN}", "lecturer", None, ["BCS1563", "BCS2513", "BCS3524"]),
    (f"s201310001053@{EMAIL_DOMAIN}", "student", "201310-001053", []),
    (f"s201302009498@{EMAIL_DOMAIN}", "student", "201302-009498", []),
    (f"s201310028262@{EMAIL_DOMAIN}", "student", "201310-028262", []),
]
# ---------- Sections 10-11: L04-L10 (D8) ----------
# Real accounts with their assignments, but never used by testers. Kept OUT of ACCOUNTS so
# tests/conftest.py and this script's main() still seed only the 9 test accounts.
# scripts/reset_and_seed.py seeds ACCOUNTS + EXTRA_LECTURERS (16 accounts).
EXTRA_LECTURERS = [
    (f"l04@{EMAIL_DOMAIN}", "lecturer", None, ["BCS1523", "BCS2524"]),
    (f"l05@{EMAIL_DOMAIN}", "lecturer", None, ["BCS1534", "BCS2533"]),
    (f"l06@{EMAIL_DOMAIN}", "lecturer", None, ["BCS1543", "BCS2573"]),
    (f"l07@{EMAIL_DOMAIN}", "lecturer", None, ["BCS2553", "BCS2583"]),
    (f"l08@{EMAIL_DOMAIN}", "lecturer", None, ["BCS2593", "BCS3573"]),
    (f"l09@{EMAIL_DOMAIN}", "lecturer", None, ["BCS3513", "BCS3563"]),
    (f"l10@{EMAIL_DOMAIN}", "lecturer", None, ["BCS3553"]),
]


def main():
    conn = get_db_connection()
    created = []
    try:
        cur = conn.cursor()

        cur.executemany(
            """INSERT INTO courses (course_code, course_name, level, credits, intake)
               VALUES (%s, %s, %s, %s, %s)
               ON DUPLICATE KEY UPDATE course_name = VALUES(course_name), level = VALUES(level),
                                       credits = VALUES(credits), intake = VALUES(intake)""",
            COURSES,
        )
        print(f"Courses: {len(COURSES)} loaded")

        for email, role, student_id, courses in ACCOUNTS:
            cur.execute("SELECT id FROM users WHERE email = %s", (email,))
            row = cur.fetchone()
            if row:
                user_id = row[0]
                status = "exists (unchanged)"
            else:
                password = secrets.token_urlsafe(12)
                cur.execute(
                    "INSERT INTO users (email, hashed_password, role, student_id) VALUES (%s, %s, %s, %s)",
                    (email, hash_password(password), role, student_id),
                )
                user_id = cur.lastrowid
                created.append((email, role, password))
                status = "created"

            for course_code in courses:
                cur.execute(
                    "INSERT IGNORE INTO lecturer_assignments (lecturer_id, course_code) VALUES (%s, %s)",
                    (user_id, course_code),
                )
            extra = f" -> {', '.join(courses)}" if courses else ""
            print(f"  {role:<8} {email:<32} {status}{extra}")

        conn.commit()
    finally:
        conn.close()

    if created:
        with open(CREDENTIALS_FILE, "a", encoding="utf-8") as f:
            f.write(f"# Created by seed_accounts.py at {datetime.now():%Y-%m-%d %H:%M:%S}\n")
            for email, role, password in created:
                f.write(f"{role}\t{email}\t{password}\n")
        print(f"Initial passwords for {len(created)} new account(s) written to {CREDENTIALS_FILE}")
    else:
        print("No new accounts created.")


if __name__ == "__main__":
    main()
