"""
Field-level encryption: AES-256-GCM, with the AES key wrapped by RSA-2048 (OAEP, SHA-256).

Key files (created once by scripts/generate_keys.py, git-ignored):
  keys/rsa_private.pem  PKCS#8, encrypted with RSA_PASSPHRASE from .env
  keys/rsa_public.pem
  keys/aes_key.wrapped  the AES-256 key, RSA-OAEP encrypted with the public key

The AES key is unwrapped once per process (first use) and cached in memory.
"""
import hashlib
import json
import os

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from dotenv import load_dotenv

load_dotenv()

ROOT = os.path.dirname(os.path.abspath(__file__))
KEY_DIR = os.path.join(ROOT, "keys")
PRIVATE_KEY_PATH = os.path.join(KEY_DIR, "rsa_private.pem")
PUBLIC_KEY_PATH = os.path.join(KEY_DIR, "rsa_public.pem")
WRAPPED_AES_KEY_PATH = os.path.join(KEY_DIR, "aes_key.wrapped")

NONCE_BYTES = 12
TAG_BYTES = 16

_aes_key = None


def rsa_passphrase():
    passphrase = os.getenv("RSA_PASSPHRASE")
    if not passphrase:
        raise RuntimeError("RSA_PASSPHRASE is not set in .env")
    return passphrase


def get_aes_key():
    """Unwraps the AES key with the RSA private key on first call; later calls reuse it."""
    global _aes_key
    if _aes_key is None:
        if not os.path.exists(WRAPPED_AES_KEY_PATH):
            raise RuntimeError("Key files missing — run: python scripts/generate_keys.py")
        with open(PRIVATE_KEY_PATH, "rb") as f:
            private_key = RSA.import_key(f.read(), passphrase=rsa_passphrase())
        with open(WRAPPED_AES_KEY_PATH, "rb") as f:
            wrapped = f.read()
        _aes_key = PKCS1_OAEP.new(private_key, hashAlgo=SHA256).decrypt(wrapped)
    return _aes_key


def set_aes_key(key):
    """Replaces the cached AES key. Called only by rotation.py, after the re-encrypted
    rows have been committed. Single-process server only: another process would keep its
    own old cached key."""
    global _aes_key
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("AES key must be 32 bytes (AES-256)")
    _aes_key = key


def canonical_bytes(value):
    """The one serialisation used for both encryption and data_hash: sorted keys, no spaces."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def data_hash(value):
    """SHA-256 hex digest of the canonical plaintext."""
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def encrypt_field(value, context):
    """Encrypts a JSON-serialisable value. Returns (ciphertext, nonce, tag), each bytes.

    `context` is bound as GCM associated data (e.g. "grade:201310-001053:BCS1513"), so a
    ciphertext copied onto a different row fails authentication instead of decrypting."""
    cipher = AES.new(get_aes_key(), AES.MODE_GCM, nonce=get_random_bytes(NONCE_BYTES))
    cipher.update(context.encode("utf-8"))
    ciphertext, tag = cipher.encrypt_and_digest(canonical_bytes(value))
    return ciphertext, cipher.nonce, tag


def decrypt_field(ciphertext, nonce, tag, context):
    """Reverses encrypt_field. Raises ValueError if the data, nonce, tag or context don't match."""
    cipher = AES.new(get_aes_key(), AES.MODE_GCM, nonce=bytes(nonce))
    cipher.update(context.encode("utf-8"))
    plaintext = cipher.decrypt_and_verify(bytes(ciphertext), bytes(tag))
    return json.loads(plaintext.decode("utf-8"))


def grade_context(student_id, course_code):
    return f"grade:{student_id}:{course_code}"


def mfa_context(user_id):
    return f"mfa:{user_id}"
