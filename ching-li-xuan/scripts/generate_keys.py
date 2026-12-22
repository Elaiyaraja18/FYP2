"""
One-off key setup: RSA-2048 keypair + a random AES-256 key wrapped with the RSA public key.
The private key is stored encrypted with RSA_PASSPHRASE from .env.

Run once from the project root:  python scripts/generate_keys.py

Refuses to run if keys already exist: replacing them would make every encrypted grade and
MFA secret unreadable (re-encrypting under a new key is the FYP2 key-rotation feature).
Back up keys/ and the RSA_PASSPHRASE together — losing either loses the data.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from Crypto.Cipher import PKCS1_OAEP  # noqa: E402
from Crypto.Hash import SHA256  # noqa: E402
from Crypto.PublicKey import RSA  # noqa: E402
from Crypto.Random import get_random_bytes  # noqa: E402

from crypto_utils import (KEY_DIR, PRIVATE_KEY_PATH, PUBLIC_KEY_PATH,  # noqa: E402
                          WRAPPED_AES_KEY_PATH, get_aes_key, rsa_passphrase)

RSA_BITS = 2048
AES_KEY_BYTES = 32


def main():
    existing = [p for p in (PRIVATE_KEY_PATH, PUBLIC_KEY_PATH, WRAPPED_AES_KEY_PATH) if os.path.exists(p)]
    if existing:
        sys.exit("Key files already exist; not overwriting:\n  " + "\n  ".join(existing))

    passphrase = rsa_passphrase()
    os.makedirs(KEY_DIR, exist_ok=True)

    rsa_key = RSA.generate(RSA_BITS)
    with open(PRIVATE_KEY_PATH, "wb") as f:
        f.write(rsa_key.export_key(format="PEM", passphrase=passphrase, pkcs=8,
                                   protection="scryptAndAES256-CBC"))
    with open(PUBLIC_KEY_PATH, "wb") as f:
        f.write(rsa_key.publickey().export_key(format="PEM"))

    aes_key = get_random_bytes(AES_KEY_BYTES)
    with open(WRAPPED_AES_KEY_PATH, "wb") as f:
        f.write(PKCS1_OAEP.new(rsa_key.publickey(), hashAlgo=SHA256).encrypt(aes_key))

    # Round-trip check through the same loader the app uses.
    if get_aes_key() != aes_key:
        sys.exit("Key round-trip check failed")
    print(f"Created RSA-{RSA_BITS} keypair and wrapped AES-256 key in {KEY_DIR}")


if __name__ == "__main__":
    main()
