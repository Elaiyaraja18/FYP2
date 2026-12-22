"""
AES key rotation (FYP2 Week 4, workflow step 5.5; docs/FYP2_Development_Plan.md Week 4).

rotate_key(admin_id) replaces the AES-256 key that protects every grade AND every stored
MFA secret (users.mfa_secret uses the same key), and returns counts only:
    {"grades": n, "mfa": m}

ASSUMPTIONS (stated limitation): a single-process server (the new key is swapped into this
process's memory only), and nobody else creating or editing grades while it runs.
The RSA key pair is NOT rotated. No schema change.

Order of work:
  (a) back up keys/aes_key.wrapped to keys/aes_key.wrapped.bak-<timestamp>
  (b) new 32-byte key -> wrap with the RSA public key -> keys/aes_key.wrapped.new,
      then unwrap that file with the private key and check it gives the same key back
  (c) ONE database transaction: lock every grade row and every MFA user row, decrypt with
      the old key, re-encrypt the SAME plaintext bytes with the new key (fresh nonce per
      row, same GCM context), spot-check a few rows, log KEY_ROTATE, commit
  (d) only after the commit: move the .new file over aes_key.wrapped, then switch the
      in-memory key (crypto_utils.set_aes_key)

Failures:
  - before the commit -> roll back, delete the .new file this run created, keep the old
    key in memory and on disk, raise RotationError (record ids only in the message)
  - after the commit  -> raise KeyFileNotReplacedError (the database is on the NEW key)

Never in logs, exceptions, flash messages or the audit log: plaintext marks, grades, MFA
secrets or key bytes. Key file paths are always read as crypto_utils.<NAME> attributes at
call time (never copied), so the tests can point them at a temporary copy of keys/.

MANUAL RECOVERY, if KeyFileNotReplacedError says the key file was not replaced
(database committed on the new key, keys/aes_key.wrapped still holds the OLD key):
  1. Do NOT restart the server yet: this running process already uses the new key.
  2. Copy keys/aes_key.wrapped.new over keys/aes_key.wrapped (the old wrapped key is also
     saved in keys/aes_key.wrapped.bak-<timestamp>). Never delete aes_key.wrapped.new
     before this: until then it is the only copy of the new key on disk.
  3. Restart the server, then check that a grade decrypts and an Admin can log in with TOTP.
"""
import os
import shutil
from datetime import datetime

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

import crypto_utils
from audit import log_action
from crypto_utils import grade_context, mfa_context
from db import get_db_connection

AES_KEY_BYTES = 32
NONCE_BYTES = 12
SPOT_CHECK_GRADES = 5


class RotationError(Exception):
    """Rotation failed BEFORE the commit: nothing was changed, the old key is still in use."""


class KeyFileNotReplacedError(Exception):
    """Something failed AFTER the commit: the database is already on the NEW key."""


# ---------- Small AES-GCM helpers that take the key explicitly ----------
# encrypt_field/decrypt_field always use the cached key and (de)serialise JSON; rotation needs
# two keys at once and must keep the exact plaintext bytes, so these work on raw bytes.

def _decrypt_bytes(key, ciphertext, nonce, tag, context):
    """Returns the plaintext bytes. Raises ValueError if the GCM check fails."""
    cipher = AES.new(key, AES.MODE_GCM, nonce=bytes(nonce))
    cipher.update(context.encode("utf-8"))
    return cipher.decrypt_and_verify(bytes(ciphertext), bytes(tag))


def _encrypt_bytes(key, plaintext, context):
    """Encrypts plaintext bytes as-is (no re-serialising), with a fresh random nonce."""
    cipher = AES.new(key, AES.MODE_GCM, nonce=get_random_bytes(NONCE_BYTES))
    cipher.update(context.encode("utf-8"))
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return ciphertext, cipher.nonce, tag


# ---------- RSA wrapping (same scheme as scripts/generate_keys.py: OAEP + SHA-256) ----------

def _wrap(aes_key):
    with open(crypto_utils.PUBLIC_KEY_PATH, "rb") as f:
        public_key = RSA.import_key(f.read())
    return PKCS1_OAEP.new(public_key, hashAlgo=SHA256).encrypt(aes_key)


def _unwrap_file(path):
    with open(crypto_utils.PRIVATE_KEY_PATH, "rb") as f:
        private_key = RSA.import_key(f.read(), passphrase=crypto_utils.rsa_passphrase())
    with open(path, "rb") as f:
        return PKCS1_OAEP.new(private_key, hashAlgo=SHA256).decrypt(f.read())


# ---------- The database part, step (c) ----------

def _reencrypt_all(cur, old_key, new_key):
    """Re-encrypts every grade and MFA secret inside the caller's transaction.
    Returns (number of grades, number of MFA secrets). Raises RotationError on any problem."""
    # FOR UPDATE: lock the rows so nothing changes them between our read and our UPDATE.
    cur.execute("""SELECT id, student_id, course_code, encrypted_grade, nonce, tag
                   FROM grades ORDER BY id FOR UPDATE""")
    grade_rows = cur.fetchall()
    cur.execute("""SELECT id, mfa_secret, mfa_nonce, mfa_tag
                   FROM users WHERE mfa_secret IS NOT NULL ORDER BY id FOR UPDATE""")
    mfa_rows = cur.fetchall()

    # 1. Decrypt EVERYTHING with the old key first. A row that fails its GCM check has been
    #    tampered with: abort the whole rotation and report its id, so re-encrypting doesn't
    #    overwrite the evidence. No row is skipped.
    grade_plain, bad_grades = {}, []
    for grade_id, student_id, course_code, ciphertext, nonce, tag in grade_rows:
        context = grade_context(student_id, course_code)
        try:
            grade_plain[grade_id] = (context, _decrypt_bytes(old_key, ciphertext, nonce, tag, context))
        except ValueError:
            bad_grades.append(grade_id)
    mfa_plain, bad_users = {}, []
    for user_id, ciphertext, nonce, tag in mfa_rows:
        context = mfa_context(user_id)
        try:
            mfa_plain[user_id] = (context, _decrypt_bytes(old_key, ciphertext, nonce, tag, context))
        except ValueError:
            bad_users.append(user_id)
    if bad_grades or bad_users:
        raise RotationError(
            "Integrity check failed with the current key for "
            f"grade record ids {bad_grades or 'none'} and MFA user ids {bad_users or 'none'}. "
            "Rotation aborted so this evidence is not overwritten; investigate these records first.")

    # 2. Re-encrypt the same plaintext bytes with the new key (fresh nonce, same context).
    #    grades.data_hash is not touched: the plaintext is unchanged, so it stays valid.
    for grade_id, (context, plaintext) in grade_plain.items():
        cur.execute("UPDATE grades SET encrypted_grade = %s, nonce = %s, tag = %s WHERE id = %s",
                    (*_encrypt_bytes(new_key, plaintext, context), grade_id))
    for user_id, (context, plaintext) in mfa_plain.items():
        cur.execute("UPDATE users SET mfa_secret = %s, mfa_nonce = %s, mfa_tag = %s WHERE id = %s",
                    (*_encrypt_bytes(new_key, plaintext, context), user_id))

    # 3. Spot check before committing: read a few rows back and decrypt with the NEW key.
    grade_ids = sorted(grade_plain)
    sample = sorted(set(grade_ids[:SPOT_CHECK_GRADES - 1] + grade_ids[-1:]))
    for grade_id in sample:
        cur.execute("SELECT encrypted_grade, nonce, tag FROM grades WHERE id = %s", (grade_id,))
        ciphertext, nonce, tag = cur.fetchone()
        context, plaintext = grade_plain[grade_id]
        if _decrypt_bytes(new_key, ciphertext, nonce, tag, context) != plaintext:
            raise RotationError(f"Spot check failed for grade record id {grade_id}.")
    for user_id, (context, plaintext) in mfa_plain.items():
        cur.execute("SELECT mfa_secret, mfa_nonce, mfa_tag FROM users WHERE id = %s", (user_id,))
        ciphertext, nonce, tag = cur.fetchone()
        if _decrypt_bytes(new_key, ciphertext, nonce, tag, context) != plaintext:
            raise RotationError(f"Spot check failed for MFA user id {user_id}.")

    return len(grade_plain), len(mfa_plain)


def rotate_key(admin_id):
    """Rotates the AES key. Returns {"grades": n, "mfa": m}. See the module docstring."""
    wrapped_path = crypto_utils.WRAPPED_AES_KEY_PATH
    new_path = wrapped_path + ".new"
    backup_path = f"{wrapped_path}.bak-{datetime.now():%Y%m%d-%H%M%S-%f}"

    # ---------- Before the commit: any failure -> nothing changes ----------
    created_new_file = False
    conn = None
    try:
        if os.path.exists(new_path):
            # Could be the only copy of a key from an earlier rotation that failed after its
            # commit (see MANUAL RECOVERY). Never overwrite or delete it automatically.
            raise RotationError("keys/aes_key.wrapped.new already exists from an earlier rotation. "
                                "Follow the recovery note in rotation.py before rotating again.")
        old_key = crypto_utils.get_aes_key()

        # (a) Backup of the current wrapped key.
        shutil.copy2(wrapped_path, backup_path)

        # (b) New key, wrapped and written to .new, then proven to unwrap correctly.
        new_key = get_random_bytes(AES_KEY_BYTES)
        created_new_file = True
        with open(new_path, "wb") as f:
            f.write(_wrap(new_key))
        if _unwrap_file(new_path) != new_key:
            raise RotationError("The new wrapped key did not unwrap correctly.")

        # (c) One transaction: re-encrypt everything, log KEY_ROTATE, commit.
        conn = get_db_connection()
        cur = conn.cursor()
        grade_count, mfa_count = _reencrypt_all(cur, old_key, new_key)
        log_action(cur, admin_id, "KEY_ROTATE", None)  # data_hash NULL: no single grade
        conn.commit()
    except Exception as e:
        if conn is not None:
            conn.rollback()
        if created_new_file and os.path.exists(new_path):
            os.remove(new_path)  # only the file THIS run created
        if isinstance(e, RotationError):
            raise
        # Only the error type: library messages are not shown, so no value can leak through.
        raise RotationError(f"Unexpected {type(e).__name__} before the commit.") from e
    finally:
        if conn is not None:
            conn.close()

    # ---------- After the commit: the database is on the NEW key ----------
    # Any exception from here on is a KeyFileNotReplacedError, never "nothing was changed".
    file_replaced = False
    try:
        try:
            os.replace(new_path, wrapped_path)  # (d) atomic on the same disk
            file_replaced = True
        finally:
            # Always switch the in-memory key, even if the file move failed, so this
            # process keeps matching the database. The .new and .bak files stay as they are.
            crypto_utils.set_aes_key(new_key)
    except Exception as e:
        if not file_replaced:
            raise KeyFileNotReplacedError(
                "Key rotation was committed: the database is already on the NEW key, but "
                "keys/aes_key.wrapped could not be replaced and still holds the OLD key. "
                "Do NOT restart the server. Follow the recovery note in rotation.py "
                "(the new key is in keys/aes_key.wrapped.new).") from e
        raise KeyFileNotReplacedError(
            "Key rotation was committed and keys/aes_key.wrapped holds the NEW key, but the "
            "running server could not switch to it. Restart the server to load the new key.") from e

    return {"grades": grade_count, "mfa": mfa_count}
