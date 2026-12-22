"""
Tamper verification (FYP2 Phase 7; decisions D5, D6, D7, D9, D10).

verify_all() makes two read-only passes inside ONE read-only transaction (a consistent
snapshot, so rows written while it runs cannot cause false alarms, and MySQL refuses writes):

  Pass 1: audit_log in id order, in batches (chain check)
    - each entry_hash is recomputed with audit.compute_entry_hash(), the same function
      log_action() uses (D7: data_hash is inside the hash)          -> ENTRY_HASH_MISMATCH
    - the first previous_hash is GENESIS_HASH ("0" * 64, D10) and every other one equals the
      entry_hash stored in the row before it                         -> PREVIOUS_HASH_MISMATCH
    - an action the system never writes                              -> UNKNOWN_ACTION
    - remembers, per grade id, the data_hash of its LATEST WRITE entry (GRADE_CREATE,
      GRADE_EDIT, SEED_CREATE). GRADE_VIEW and KEY_ROTATE entries are chain-checked but never
      used for data hashes (D6), so a view entry cannot "launder" a tampered record.
  Pass 2: grades in id order, in batches
    - no write entry for this grade id (inserted straight into the DB) -> NO_WRITE_ENTRY
    - AES-GCM decrypt with context grade:<student_id>:<course_code>  -> GCM_FAILURE
    - hash of the decrypted value != its latest write entry's data_hash
      (rollback replay: GCM passes, only this catches it)            -> DATA_HASH_MISMATCH
    - grades.data_hash != hash of the decrypted value                 -> STORED_HASH_MISMATCH
  Then: a write entry whose grade id is no longer in grades           -> GRADE_MISSING

D5: decryption happens inside this module only. The result holds ids, reason codes, counts
and times: never a mark, grade, plaintext, key or ciphertext. Nothing is printed.
D9: fail closed. Any exception, including a missing or unreadable key, gives status "ERROR"
(verification could not complete), never "PASS".
Verification runs are NOT written to audit_log: D2 lists the logged actions (create, view,
edit, seed, key rotation), and neither the plan nor the workflow adds verification.

Known limitation (Chapter 3, section 3.9.1): editing or removing only the NEWEST audit_log
entry (or the newest few, by truncating the tail) cannot be detected, because no later entry
links to it. Detecting that needs an anchor outside the database; out of scope.

Result (a stable structure; the signed PDF report reuses it):
  {"status": "PASS" | "FAIL" | "ERROR",
   "started_at": "YYYY-MM-DD HH:MM:SS", "finished_at": "YYYY-MM-DD HH:MM:SS",
   "entries_checked": int, "grades_checked": int,
   "first_broken_entry_id": int or None,
   "last_entry_id": int or None, "last_entry_hash": str or None,  # the chain head: newest
                                            # audit_log entry in the snapshot (signed into reports)
   "problem_count": int,                   # the true total, never capped
   "problems_by_reason": {reason: count},
   "problems": [{"kind": "entry" | "grade", "id": int, "reason": str}, ...],  # first MAX_PROBLEMS
   "problems_truncated": bool,
   "error": None | "KEY_UNAVAILABLE" | "DATABASE_ERROR" | "UNEXPECTED_ERROR",
   "error_type": None | exception class name}
"""
from datetime import datetime

import mysql.connector

import crypto_utils
from audit import GENESIS_HASH, TS_FORMAT, compute_entry_hash
from crypto_utils import data_hash, decrypt_field, grade_context
from db import get_db_connection

BATCH_SIZE = 1000
MAX_PROBLEMS = 200  # listed in the result; problem_count always has the true total
WRITE_ACTIONS = ("GRADE_CREATE", "GRADE_EDIT", "SEED_CREATE")

# "This grade has no write entry at all." A separate object, not None, because a write entry
# whose data_hash is NULL is a different case (already caught as ENTRY_HASH_MISMATCH).
_NO_ENTRY = object()

# Shown on the Admin page and (later) in the PDF. The result itself carries codes only.
REASONS = {
    "ENTRY_HASH_MISMATCH": "Log entry changed: its stored hash does not match its contents.",
    "PREVIOUS_HASH_MISMATCH": "Chain link broken: an entry before this one was removed, added or re-chained.",
    "UNKNOWN_ACTION": "Log entry has an action the system never writes.",
    "GCM_FAILURE": "Encrypted record fails its integrity check (ciphertext, nonce, tag or row changed).",
    "NO_WRITE_ENTRY": "Record has no create, edit or seed entry in the log (inserted directly).",
    "DATA_HASH_MISMATCH": "Record decrypts, but differs from its last logged write (e.g. an old value put back).",
    "STORED_HASH_MISMATCH": "The record's stored data_hash does not match its decrypted value.",
    "GRADE_MISSING": "The log has a write entry for a record that no longer exists (record deleted).",
}
ERRORS = {
    "KEY_UNAVAILABLE": "The encryption key could not be loaded. Check keys/ and RSA_PASSPHRASE.",
    "DATABASE_ERROR": "The database could not be read.",
    "UNEXPECTED_ERROR": "An unexpected error stopped the run.",
}


class _Problems:
    """Keeps the first MAX_PROBLEMS problems and counts all of them."""

    def __init__(self):
        self.listed, self.total, self.by_reason = [], 0, {}

    def add(self, kind, record_id, reason):
        self.total += 1
        self.by_reason[reason] = self.by_reason.get(reason, 0) + 1
        if len(self.listed) < MAX_PROBLEMS:
            self.listed.append({"kind": kind, "id": record_id, "reason": reason})


def _parse_action(action):
    """'GRADE_EDIT:123' -> ('GRADE_EDIT', 123); 'KEY_ROTATE' -> ('KEY_ROTATE', None);
    anything the system never writes -> None."""
    if action == "KEY_ROTATE":
        return "KEY_ROTATE", None
    name, sep, grade_id = action.partition(":")
    if sep and name in WRITE_ACTIONS + ("GRADE_VIEW",) and grade_id.isdigit():
        return name, int(grade_id)
    return None


def _check_chain(cur, problems):
    """Pass 1. Returns (entries_checked, first_broken_entry_id, {grade_id: latest write data_hash},
    last_entry_id, last_entry_hash)."""
    latest_write = {}
    previous = GENESIS_HASH
    first_broken = None
    last_hash = None
    checked = last_id = 0
    while True:
        cur.execute("""SELECT id, user_id, action, timestamp, entry_hash, previous_hash, data_hash
                       FROM audit_log WHERE id > %s ORDER BY id LIMIT %s""", (last_id, BATCH_SIZE))
        rows = cur.fetchall()
        if not rows:
            break
        for e in rows:
            checked += 1
            last_id = e["id"]
            recomputed = compute_entry_hash(e["action"], e["timestamp"].strftime(TS_FORMAT),
                                            e["user_id"], e["previous_hash"], e["data_hash"])
            for broken, reason in ((e["previous_hash"] != previous, "PREVIOUS_HASH_MISMATCH"),
                                   (e["entry_hash"] != recomputed, "ENTRY_HASH_MISMATCH")):
                if broken:
                    problems.add("entry", e["id"], reason)
                    if first_broken is None:
                        first_broken = e["id"]
            previous = e["entry_hash"]  # link to what is STORED, so one edited row is reported once
            last_hash = e["entry_hash"]
            parsed = _parse_action(e["action"])
            if parsed is None:
                problems.add("entry", e["id"], "UNKNOWN_ACTION")
            elif parsed[0] in WRITE_ACTIONS:
                latest_write[parsed[1]] = e["data_hash"]  # id order: the last write wins (D6)
    return checked, first_broken, latest_write, (last_id or None), last_hash


def _check_grades(cur, problems, latest_write):
    """Pass 2. Removes each grade it sees from latest_write; returns (grades_checked, what is
    left = write entries whose grade no longer exists)."""
    checked = last_id = 0
    while True:
        cur.execute("""SELECT id, student_id, course_code, encrypted_grade, nonce, tag, data_hash
                       FROM grades WHERE id > %s ORDER BY id LIMIT %s""", (last_id, BATCH_SIZE))
        rows = cur.fetchall()
        if not rows:
            break
        for g in rows:
            checked += 1
            last_id = g["id"]
            logged = latest_write.pop(g["id"], _NO_ENTRY)
            if logged is _NO_ENTRY:
                problems.add("grade", g["id"], "NO_WRITE_ENTRY")
            try:
                current = data_hash(decrypt_field(g["encrypted_grade"], g["nonce"], g["tag"],
                                                  grade_context(g["student_id"], g["course_code"])))
            except ValueError:  # GCM authentication failed; no plaintext is kept
                problems.add("grade", g["id"], "GCM_FAILURE")
                continue
            if logged is not _NO_ENTRY and current != logged:
                problems.add("grade", g["id"], "DATA_HASH_MISMATCH")
            if current != g["data_hash"]:
                problems.add("grade", g["id"], "STORED_HASH_MISMATCH")
    return checked, latest_write


def verify_all(get_connection=get_db_connection):
    """Runs every check. Read-only. Returns the result dict described in the module docstring.
    get_connection lets scripts/reset_and_seed.py check a database other than DB_NAME."""
    problems = _Problems()
    result = {"status": "ERROR", "started_at": datetime.now().strftime(TS_FORMAT),
              "finished_at": None, "entries_checked": 0, "grades_checked": 0,
              "first_broken_entry_id": None, "last_entry_id": None, "last_entry_hash": None,
              "error": None, "error_type": None}
    stage = "KEY_UNAVAILABLE"
    conn = None
    try:
        crypto_utils.get_aes_key()  # missing or unreadable key: ERROR, never PASS (D9)
        stage = "DATABASE_ERROR"
        conn = get_connection()
        conn.start_transaction(consistent_snapshot=True, readonly=True)
        cur = conn.cursor(dictionary=True)
        (result["entries_checked"], result["first_broken_entry_id"], latest_write,
         result["last_entry_id"], result["last_entry_hash"]) = _check_chain(cur, problems)
        result["grades_checked"], missing = _check_grades(cur, problems, latest_write)
        for grade_id in sorted(missing):
            problems.add("grade", grade_id, "GRADE_MISSING")
        conn.rollback()  # ends the read-only transaction; nothing was written
        result["status"] = "FAIL" if problems.total else "PASS"
    except Exception as e:  # fail closed: whatever happened, the result is not a pass
        result["status"] = "ERROR"
        if stage == "KEY_UNAVAILABLE":
            result["error"] = stage
        elif isinstance(e, mysql.connector.Error):
            result["error"] = "DATABASE_ERROR"
        else:
            result["error"] = "UNEXPECTED_ERROR"
        result["error_type"] = type(e).__name__  # class name only; messages could carry values
    finally:
        if conn is not None:
            conn.close()
    result.update(finished_at=datetime.now().strftime(TS_FORMAT),
                  problem_count=problems.total, problems_by_reason=problems.by_reason,
                  problems=problems.listed, problems_truncated=problems.total > len(problems.listed))
    return result
