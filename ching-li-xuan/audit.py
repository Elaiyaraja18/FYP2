"""
Hash-chained audit log (FYP2 Phase 6; decisions D1-D10 in docs/FYP2_Development_Plan.md).

Every grade create / view / edit / seed and every key rotation writes one audit_log row:
    entry_hash = SHA-256( action | timestamp | user_id | previous_hash | data_hash )   (D7)
Each row stores the previous row's entry_hash, so editing or deleting a middle row breaks
the chain. The first row's previous_hash is GENESIS_HASH ("0" * 64), never NULL (D10).

Action strings (D1; audit_log has no grade_id column, so the id goes in the action):
    GRADE_CREATE:<id>  GRADE_VIEW:<id>  GRADE_EDIT:<id>  SEED_CREATE:<id>  KEY_ROTATE
Only ids and hashes are stored: never a plaintext mark or grade.
"""
import hashlib
from datetime import datetime

import mysql.connector

from crypto_utils import data_hash
from db import get_db_connection

TS_FORMAT = "%Y-%m-%d %H:%M:%S"  # TIMESTAMP has second precision; hash exactly what is stored
GENESIS_HASH = "0" * 64
MAX_ATTEMPTS = 3
DEADLOCK_ERRNO = 1213


def compute_entry_hash(action, timestamp_str, user_id, previous_hash, data_hash_value):
    """THE one hash formula, used by log_action() now and by the verifier later (D7).
    A NULL data_hash is hashed as an empty string."""
    fields = [action, timestamp_str, str(user_id), previous_hash, data_hash_value or ""]
    return hashlib.sha256("|".join(fields).encode("utf-8")).hexdigest()


def _locked_tail_hash(cur):
    """Locks the newest audit_log row and returns its entry_hash (GENESIS_HASH if the table
    is empty), or None if a newer row turned up after the lock, so the caller re-reads.

    FOR UPDATE is a locking read: it sees the latest committed rows (not the transaction's
    snapshot) and makes a second writer wait here, so two entries can't chain to the same
    previous_hash (a fork)."""
    cur.execute("SELECT id, entry_hash FROM audit_log ORDER BY id DESC LIMIT 1 FOR UPDATE")
    row = cur.fetchone()
    if row is None:
        # Empty log: there is no row to lock, so the first entry is NOT protected by this
        # lock-and-recheck against a concurrent first write. (At REPEATABLE READ, InnoDB's gap
        # lock usually turns two first writers into a deadlock, 1213, rather than a fork; not
        # tested here, see Phase 8.) It does not happen in practice: reset_and_seed.py always
        # writes the first entries (SEED_CREATE) before the app is used.
        return GENESIS_HASH
    tail_id, tail_hash = row[0], row[1]
    cur.execute("SELECT id FROM audit_log WHERE id > %s LIMIT 1 FOR UPDATE", (tail_id,))
    if cur.fetchone() is not None:
        return None  # the row we locked is no longer the newest one
    return tail_hash


def log_action(cur, user_id, action, data_hash_value=None):
    """Appends one chained entry using the CALLER's cursor, inside the caller's transaction.
    Never commits and never opens its own connection, so the grade write and its log entry
    commit or roll back together (D9). Returns the new entry_hash.

    Deadlock (1213) is NOT retried here: MySQL has already rolled back the caller's whole
    transaction (including any grade write), so writing the entry now would log an action
    that didn't happen. The error is raised so the caller can retry the whole transaction."""
    previous_hash = None
    for _ in range(MAX_ATTEMPTS):
        previous_hash = _locked_tail_hash(cur)
        if previous_hash is not None:
            break
    if previous_hash is None:
        raise RuntimeError("audit_log tail kept changing; entry not written")

    timestamp_str = datetime.now().strftime(TS_FORMAT)  # inserted and hashed as this exact string
    entry_hash = compute_entry_hash(action, timestamp_str, user_id, previous_hash, data_hash_value)
    cur.execute(
        """INSERT INTO audit_log (user_id, action, timestamp, entry_hash, previous_hash, data_hash)
           VALUES (%s, %s, %s, %s, %s, %s)""",
        (user_id, action, timestamp_str, entry_hash, previous_hash, data_hash_value),
    )
    return entry_hash


def view_data_hash(record):
    """data_hash for a GRADE_VIEW entry (D6). Only hashes values that were already decrypted
    for the screen; never decrypts anything itself.
      - Admin rows are masked (grade_records._masked has no "integrity_error" key): None
      - rows that failed the GCM integrity check: None
      - Lecturer/Student rows: hash of exactly what was shown"""
    if "integrity_error" not in record or record["integrity_error"]:
        return None
    return data_hash({"mark": record["mark"], "grade": record["grade"]})


def log_views(user_id, records):
    """One GRADE_VIEW:<id> entry per record shown on a page (D3), in ONE transaction.
    Raises if logging fails, so the caller can refuse to show the page (D9).

    This transaction holds only log entries, so on a deadlock (1213) it is safe to retry
    the whole thing (MAX_ATTEMPTS times)."""
    if not records:
        return
    for attempt in range(1, MAX_ATTEMPTS + 1):
        conn = get_db_connection()
        try:
            cur = conn.cursor()
            for record in records:
                log_action(cur, user_id, f"GRADE_VIEW:{record['id']}", view_data_hash(record))
            conn.commit()
            return
        except mysql.connector.Error as e:
            conn.rollback()
            if e.errno == DEADLOCK_ERRNO and attempt < MAX_ATTEMPTS:
                continue
            raise
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
