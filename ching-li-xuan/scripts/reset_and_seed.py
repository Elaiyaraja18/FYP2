"""
Reset and reseed a RBHE Secure Grading System database from scratch (FYP2 Phase 6.4; D8, D10).

DEVELOPMENT TOOLING ONLY. This script is the only place in the project allowed to clear
tables. The "no hard deletion of grades" rule applies to the application (no delete route and
no DELETE statement for grades, under any role), not to this test-data reset
(Implementation_Workflow.md, "Reset Script": drop and rebuild from schema.sql).

Steps:
  1. Pre-flight, changes nothing: DB_NAME allowed, --confirm-reset matches, key files present,
     no unfinished key rotation (keys/aes_key.wrapped.new), the seed CSV gives the 6 spec
     section 11 records, schema.sql readable, and DB_NAME holds no table other than the five
     this script manages. A database that does not exist, is empty, or has only some of the
     five tables is fine (for example a rerun after a failed reset). Prints the row counts
     that will be removed (0 for a missing table).
  2. DROP DATABASE, CREATE DATABASE, build every table from schema.sql.
  3. Seeds 22 courses, 16 accounts (D8: 3 Admin, 10 Lecturer, 3 Student, all
     must_change_password = 0), an encrypted TOTP secret for each Admin/Lecturer (context
     mfa:<user_id>), lecturer assignments, and the grade subset. Each grade is inserted with
     insert_grade() and gets its SEED_CREATE:<id> entry through log_action() in the same
     transaction, committed in batches. The chain starts at "0" * 64 (D10).
  4. self_check(): counts, hash chain, and every grade decrypts with a data_hash matching both
     grades.data_hash and its SEED_CREATE entry. Problems are printed (ids only) and the
     script exits with an error.
  5. Only then: passwords and TOTP secrets go to test_accounts.txt (git-ignored, written via
     .new then os.replace). They are never printed.
A failure in step 1 leaves DB_NAME untouched. A failure in steps 2-5 leaves it empty or
incomplete: run the script again, or restore your dump. keys/ is only read, never written.

Performance tiers (securegrade_perf: 10k / 20k / 32,593) will be added in Phase 8.

Run from the project root, with the Flask app STOPPED, and log everyone out afterwards (an old
session cookie holds a user id that may belong to a different account after the reset):
    python scripts/reset_and_seed.py --dry-run                          # step 1 only
    python scripts/reset_and_seed.py --confirm-reset securegrade_db     # 2,500 grades
    python scripts/reset_and_seed.py --confirm-reset securegrade_db --limit 500
"""
import argparse
import os
import secrets
import sys
from datetime import datetime

import mysql.connector
import pyotp

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import crypto_utils  # noqa: E402
from audit import log_action  # noqa: E402
from auth import MFA_ROLES, hash_password  # noqa: E402
from crypto_utils import data_hash, encrypt_field, mfa_context  # noqa: E402
from grade_records import insert_grade  # noqa: E402
from seed_accounts import ACCOUNTS, COURSES, EXTRA_LECTURERS  # noqa: E402
from seed_grades import BATCH_SIZE, DEFAULT_LIMIT, choose_subset, load_rows, payload  # noqa: E402
from verify import verify_all  # noqa: E402

ALLOWED_DB_NAMES = ("securegrade_db", "securegrade_perf")  # the only names the command line accepts
TEST_DB_NAME = "securegrade_reset_test"  # accepted by reset() only, for tests/test_reset.py
TABLES = ("users", "courses", "lecturer_assignments", "grades", "audit_log")
SEED_USER_EMAIL = "admin1@securegrade.test"  # audit_log.user_id is NOT NULL: seed entries belong to admin1
CREDENTIALS_FILE = os.path.join(ROOT, "test_accounts.txt")

# Dataset_Adaptation_Spec.md section 11: the CSV must give exactly these six records.
SPEC_RECORDS = {
    ("201310-001053", "BCS1513"): {"mark": 44, "grade": "F"},
    ("201310-001053", "BCS1523"): {"mark": 65, "grade": "B"},
    ("201302-009498", "BCS1553"): {"mark": 75, "grade": "A-"},
    ("201302-009498", "BCS1534"): {"mark": 14, "grade": "F"},
    ("201310-028262", "BCS3524"): {"mark": 89, "grade": "A"},
    ("201310-028262", "BCS1523"): {"mark": 74, "grade": "B+"},
}


class ResetError(Exception):
    """A check failed."""


def connect(database=None):
    """Same .env credentials as db.get_db_connection(), but the database is chosen here, so the
    script can connect with no database selected (to DROP / CREATE it)."""
    return mysql.connector.connect(
        host=os.getenv("DB_HOST"),
        port=int(os.getenv("DB_PORT", "3307")),
        user=os.getenv("DB_USER"),
        password=os.getenv("DB_PASSWORD"),
        database=database,
    )


def drop_database(name):
    server = connect()
    try:
        server.cursor().execute(f"DROP DATABASE IF EXISTS `{name}`")
    finally:
        server.close()


# ---------- Step 1: pre-flight (changes nothing) ----------

def check_keys():
    """Stops unless all three key files exist, then unwraps the AES key once for the whole run."""
    for path in (crypto_utils.PRIVATE_KEY_PATH, crypto_utils.PUBLIC_KEY_PATH,
                 crypto_utils.WRAPPED_AES_KEY_PATH):
        if not os.path.exists(path):
            raise ResetError(f"Key file missing: keys/{os.path.basename(path)}. Restore keys/ "
                             "from your backup; this script never creates or changes keys.")
    if os.path.exists(crypto_utils.WRAPPED_AES_KEY_PATH + ".new"):
        raise ResetError("keys/aes_key.wrapped.new exists: a key rotation did not finish "
                         "(see rotation.py). Resolve that first.")
    crypto_utils.get_aes_key()


def choose_records(limit):
    """The grade subset (same choice as seed_grades.py), after checking the CSV gives the six
    spec section 11 records exactly. The error message never shows marks or grades."""
    rows = load_rows()
    found = {(r["student_id"], r["course_code"]): payload(r) for r in rows
             if (r["student_id"], r["course_code"]) in SPEC_RECORDS}
    if found != SPEC_RECORDS:
        raise ResetError("The seed CSV does not give the 6 spec section 11 records. "
                         "Is data/securegrade_grades_seed.csv the regenerated one?")
    return choose_subset(rows, limit)


def schema_statements():
    """schema.sql without its first two lines (CREATE DATABASE / USE securegrade_db).
    Same as tests/conftest.py: strip "--" comments first, some contain ";"."""
    with open(os.path.join(ROOT, "schema.sql"), encoding="utf-8") as f:
        lines = f.read().splitlines()
    if not (lines[0].startswith("CREATE DATABASE") and lines[1].startswith("USE ")):
        raise ResetError("schema.sql no longer starts with CREATE DATABASE / USE; check it first.")
    body = "\n".join(line.split("--")[0] for line in lines[2:])
    return [s.strip() for s in body.split(";") if s.strip()]


def table_counts(database):
    """Row count per managed table: None for the whole result if the database does not exist,
    None for a table that is missing. Refuses only if the database holds a table that is NOT
    one of the five, because DROP DATABASE would destroy data this script does not own."""
    server = connect()
    try:
        cur = server.cursor()
        cur.execute("SELECT schema_name FROM information_schema.schemata WHERE schema_name = %s",
                    (database,))
        if cur.fetchone() is None:
            return None
        cur.execute("SELECT table_name FROM information_schema.tables WHERE table_schema = %s",
                    (database,))
        found = {name for (name,) in cur.fetchall()}
        unexpected = found - set(TABLES)
        if unexpected:
            raise ResetError(f"{database} contains tables this script does not manage: "
                             f"{sorted(unexpected)}. Not touching it.")
        counts = {}
        for table in TABLES:
            if table in found:
                cur.execute(f"SELECT COUNT(*) FROM `{database}`.`{table}`")
                counts[table] = cur.fetchone()[0]
            else:
                counts[table] = None
        return counts
    finally:
        server.close()


def preflight(db_name, limit):
    """Everything that can fail WITHOUT changing anything. Returns (records, schema statements)."""
    check_keys()
    records = choose_records(limit)
    statements = schema_statements()  # read schema.sql now, so a bad file stops us before the drop
    counts = table_counts(db_name)
    if counts is None:
        print(f"{db_name} does not exist; it will be created.")
    else:
        print(f"These rows in {db_name} will be REPLACED:")
        for table in TABLES:
            if counts[table] is None:
                print(f"  {table:<22}{0:>8}  (table does not exist)")
            else:
                print(f"  {table:<22}{counts[table]:>8}")
        print("All passwords and MFA enrolments in it are wiped; the new ones go to test_accounts.txt.")
    print(f"New data: 16 accounts, {len(records)} grades, {len(records)} SEED_CREATE entries.")
    return records, statements


# ---------- Step 2: rebuild ----------

def recreate_database(db_name, statements):
    """DROP and CREATE the database, then build every table from schema.sql."""
    server = connect()
    try:
        cur = server.cursor()
        cur.execute(f"DROP DATABASE IF EXISTS `{db_name}`")
        cur.execute(f"CREATE DATABASE `{db_name}`")
    finally:
        server.close()
    conn = connect(db_name)
    try:
        cur = conn.cursor()
        for statement in statements:
            cur.execute(statement)
    finally:
        conn.close()


# ---------- Step 3: seed ----------

def seed(db_name, records):
    """Courses, accounts, TOTP, assignments, grades + SEED_CREATE. Returns the credential lines."""
    conn = connect(db_name)
    try:
        cur = conn.cursor()
        cur.executemany("""INSERT INTO courses (course_code, course_name, level, credits, intake)
                           VALUES (%s, %s, %s, %s, %s)""", COURSES)

        credentials = []  # (role, email, password, totp_secret), written to test_accounts.txt only
        user_ids = {}
        for email, role, student_id, courses in ACCOUNTS + EXTRA_LECTURERS:
            password = secrets.token_urlsafe(12)
            cur.execute("""INSERT INTO users (email, hashed_password, must_change_password, role, student_id)
                           VALUES (%s, %s, 0, %s, %s)""",
                        (email, hash_password(password), role, student_id))
            user_id = cur.lastrowid
            user_ids[email] = user_id
            totp_secret = ""
            if role in MFA_ROLES:
                # Pre-enrolled with the same encryption as /mfa/enrol: AES-GCM bound to mfa:<user_id>.
                totp_secret = pyotp.random_base32()
                ciphertext, nonce, tag = encrypt_field(totp_secret, mfa_context(user_id))
                cur.execute("UPDATE users SET mfa_secret = %s, mfa_nonce = %s, mfa_tag = %s WHERE id = %s",
                            (ciphertext, nonce, tag, user_id))
            for course_code in courses:
                cur.execute("INSERT INTO lecturer_assignments (lecturer_id, course_code) VALUES (%s, %s)",
                            (user_id, course_code))
            credentials.append((role, email, password, totp_secret))
        conn.commit()

        # Each grade and its SEED_CREATE entry go in the same transaction (Workflow seed rule 6),
        # committed every BATCH_SIZE records. log_action() reads the chain tail itself, so the
        # first entry chains from GENESIS_HASH (D10). One payload object feeds both the
        # encryption and the logged data_hash, so they cannot drift apart.
        seed_user = user_ids[SEED_USER_EMAIL]
        for i, row in enumerate(records, 1):
            grade_payload = payload(row)
            grade_id = insert_grade(cur, row["student_id"], row["course_code"], grade_payload)
            log_action(cur, seed_user, f"SEED_CREATE:{grade_id}", data_hash(grade_payload))
            if i % BATCH_SIZE == 0:
                conn.commit()
                print(f"  {i} / {len(records)} grades")
        conn.commit()
        return credentials
    finally:
        conn.close()


# ---------- Step 4: self-check ----------

def self_check(database, expected_grades):
    """Returns a list of problems (empty = clean). Reports ids only, never marks or grades.
    The chain and per-grade checks are verify.verify_all(), the same code the Admin Verify
    page runs, so the reset and the verifier can never disagree."""
    problems = []
    conn = connect(database)
    try:
        cur = conn.cursor(dictionary=True)

        cur.execute("SELECT role, COUNT(*) AS n FROM users GROUP BY role")
        roles = {r["role"]: r["n"] for r in cur.fetchall()}
        if roles != {"admin": 3, "lecturer": 10, "student": 3}:
            problems.append(f"accounts by role are {roles}")
        cur.execute("""SELECT COUNT(*) AS n FROM users WHERE must_change_password <> 0
                       OR (role = 'student' AND mfa_secret IS NOT NULL)
                       OR (role <> 'student' AND mfa_secret IS NULL)""")
        if cur.fetchone()["n"]:
            problems.append("must_change_password or MFA enrolment is wrong on some accounts")
        cur.execute("SELECT COUNT(DISTINCT course_code) AS n FROM lecturer_assignments")
        if cur.fetchone()["n"] != len(COURSES):
            problems.append("not every course has a lecturer")

        # A fresh reset holds SEED_CREATE entries only.
        cur.execute("SELECT COUNT(*) AS n FROM audit_log WHERE action NOT LIKE 'SEED\\_CREATE:%%'")
        if cur.fetchone()["n"]:
            problems.append("audit_log holds entries other than SEED_CREATE")
    finally:
        conn.close()

    # Chain, GCM, data-hash, missing-entry and deleted-grade checks (read-only).
    result = verify_all(get_connection=lambda: connect(database))
    if result["status"] == "ERROR":
        problems.append(f"verification could not complete ({result['error']})")
    for p in result["problems"]:
        problems.append(f"{p['kind']} {p['id']}: {p['reason']}")
    if result["problems_truncated"]:
        problems.append(f"... {result['problem_count'] - len(result['problems'])} more problems")
    if result["entries_checked"] != expected_grades or result["grades_checked"] != expected_grades:
        problems.append(f"{result['grades_checked']} grades and {result['entries_checked']} log "
                        f"entries; expected {expected_grades} of each")
    return problems


# ---------- Step 5: credentials ----------

def write_credentials(path, db_name, credentials):
    """Writes to <path>.new; reset() moves it over <path> with os.replace."""
    with open(path + ".new", "w", encoding="utf-8") as f:
        f.write(f"# Created by reset_and_seed.py for {db_name} at {datetime.now():%Y-%m-%d %H:%M:%S}\n")
        f.write("# role\temail\tpassword\ttotp_secret (type the secret into an authenticator app)\n")
        for role, email, password, totp_secret in credentials:
            f.write(f"{role}\t{email}\t{password}\t{totp_secret}\n")


def reset(db_name, limit=DEFAULT_LIMIT, credentials_file=CREDENTIALS_FILE):
    if db_name not in ALLOWED_DB_NAMES and db_name != TEST_DB_NAME:
        raise ResetError(f"Refusing to reset '{db_name}'.")

    # Step 1: nothing has been changed if this raises.
    records, statements = preflight(db_name, limit)

    # Steps 2-5: from here on, a failure leaves db_name empty or incomplete.
    try:
        print(f"Dropping and rebuilding {db_name} ...")
        recreate_database(db_name, statements)
        credentials = seed(db_name, records)
        problems = self_check(db_name, len(records))
        if problems:
            print(f"Self-check found {len(problems)} problem(s) (ids only):")
            for problem in problems[:50]:
                print(f"  {problem}")
            if len(problems) > 50:
                print(f"  ... and {len(problems) - 50} more")
            raise ResetError(f"self-check failed; {credentials_file} was not written")
        write_credentials(credentials_file, db_name, credentials)  # -> <file>.new
        os.replace(credentials_file + ".new", credentials_file)
    except BaseException:  # includes Ctrl+C
        if os.path.exists(credentials_file + ".new"):
            os.remove(credentials_file + ".new")
        print(f"{db_name} is empty or incomplete. Run the script again, or restore your dump.")
        raise

    print(f"Done: {db_name} now has 16 accounts, {len(records)} grades and {len(records)} "
          f"SEED_CREATE entries (chain from genesis). Self-check: 0 problems.")
    print(f"Passwords and TOTP secrets: {credentials_file}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Reset and reseed the database (dev tooling only).")
    parser.add_argument("--confirm-reset", metavar="DB_NAME", help="must equal DB_NAME from .env")
    parser.add_argument("--dry-run", action="store_true", help="run step 1 only; changes nothing")
    parser.add_argument("--limit", type=int, default=DEFAULT_LIMIT)
    args = parser.parse_args(argv)

    db_name = os.getenv("DB_NAME", "")
    if db_name not in ALLOWED_DB_NAMES:
        sys.exit(f"Refusing: DB_NAME is '{db_name}'. Only {' or '.join(ALLOWED_DB_NAMES)} can be reset.")
    try:
        if args.dry_run:
            preflight(db_name, args.limit)
            print("Dry run: nothing was changed.")
        elif args.confirm_reset != db_name:
            sys.exit(f"Refusing: pass --confirm-reset {db_name} to reset {db_name}.")
        else:
            reset(db_name, args.limit)
    except ResetError as e:
        sys.exit(f"Stopped: {e}")


if __name__ == "__main__":
    main()
