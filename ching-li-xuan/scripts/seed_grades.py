"""
Seed grade records from data/securegrade_grades_seed.csv, encrypted through the system's
own encrypt_field() (via grade_records.insert_grade) — never plaintext, never pre-encrypted.

Run from the project root, after seed_accounts.py and generate_keys.py:
    python scripts/seed_grades.py              # 2,500 records (the FYP1 dev subset)
    python scripts/seed_grades.py --limit 500

The subset always includes the 6 test-student records (spec §11); the rest is a fixed,
reproducible random sample. mark/grade are seeded exactly as in the CSV (the CSV is the
source of truth), never recomputed. Re-runnable: records already present are skipped.
There is no DELETE here — to start over, reset the database from schema.sql.
Superseded by scripts/reset_and_seed.py, which also writes the SEED_CREATE audit entries.
Grades added by this script alone have no audit entry, and the verifier will flag them.
"""
import argparse
import csv
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from crypto_utils import get_aes_key  # noqa: E402
from db import get_db_connection  # noqa: E402
from grade_records import insert_grade  # noqa: E402

CSV_PATH = os.path.join(ROOT, "data", "securegrade_grades_seed.csv")
EXPECTED_HEADER = ["student_id", "course_id", "mark", "grade"]
TEST_STUDENTS = {"201310-001053", "201302-009498", "201310-028262"}
DEFAULT_LIMIT = 2500
BATCH_SIZE = 500
SAMPLE_SEED = 20260926  # fixed so the same subset is chosen on every run


def load_rows():
    with open(CSV_PATH, newline="", encoding="utf-8") as f:
        reader = csv.reader(f)
        header = next(reader)
        if header != EXPECTED_HEADER:
            sys.exit(f"Unexpected CSV header {header}; expected {EXPECTED_HEADER}")
        # The CSV (from adapt_dataset.py) names the column course_id; the database uses course_code.
        return [{"student_id": sid, "course_code": course, "mark": mark, "grade": grade}
                for sid, course, mark, grade in reader]


def payload(row):
    """CSV mark '44.0' -> 44; empty mark (W) -> None. Grade copied as-is."""
    return {"mark": int(float(row["mark"])) if row["mark"] else None, "grade": row["grade"]}


def choose_subset(rows, limit):
    """The 6 test-student records plus a fixed, reproducible random sample of the rest."""
    test_rows = [r for r in rows if r["student_id"] in TEST_STUDENTS]
    if len(test_rows) != 6:
        sys.exit(f"Expected 6 test-student records in the CSV, found {len(test_rows)}")
    if limit < len(test_rows):
        sys.exit(f"--limit must be at least {len(test_rows)}")
    others = [r for r in rows if r["student_id"] not in TEST_STUDENTS]
    return test_rows + random.Random(SAMPLE_SEED).sample(others, limit - len(test_rows))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=DEFAULT_LIMIT)
    args = parser.parse_args()

    rows = load_rows()
    subset = choose_subset(rows, args.limit)

    get_aes_key()  # unwrap the AES key once, up front, for the whole run

    conn = get_db_connection()
    inserted = skipped = 0
    try:
        cur = conn.cursor()
        cur.execute("SELECT course_code FROM courses")
        known_courses = {c for (c,) in cur.fetchall()}
        missing = {r["course_code"] for r in subset} - known_courses
        if missing:
            sys.exit(f"Courses not seeded yet: {sorted(missing)} — run scripts/seed_accounts.py first")
        cur.execute("SELECT student_id, course_code FROM grades")
        existing = set(cur.fetchall())

        for i, row in enumerate(subset, 1):
            if (row["student_id"], row["course_code"]) in existing:
                skipped += 1
            else:
                insert_grade(cur, row["student_id"], row["course_code"], payload(row))
                inserted += 1
            if i % BATCH_SIZE == 0:
                conn.commit()
        conn.commit()
    finally:
        conn.close()

    print(f"Subset: {len(subset)} records (6 test-student). "
          f"Inserted {inserted}, already present {skipped}.")


if __name__ == "__main__":
    main()
