"""
Offline check of a signed audit report (FYP2 Phase 7.3, D4). The plan's verify_report().

    python scripts/verify_report.py <report.pdf> <report.pdf.sig> [--public-key PATH]

Needs ONLY the two files and the system's RSA PUBLIC key (default keys/rsa_public.pem): no
database, no private key, no passphrase, no .env. It recomputes SHA-256 over the PDF bytes and
checks the RSA-PSS signature. Prints exactly one line and never prints key material:
    VALID                                  exit 0
    INVALID: signature does not match      exit 1  (PDF or .sig changed, or signed by another key)
    INVALID: cannot check (<reason>)       exit 2  (a file or the key is missing or unreadable)

Independent cross-check with OpenSSL (same scheme: PSS, SHA-256, MGF1 with SHA-256, 32-byte salt):
    openssl dgst -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32
            -verify keys/rsa_public.pem -signature report.pdf.sig report.pdf
"""
import argparse
import os
import sys

from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_PUBLIC_KEY = os.path.join(ROOT, "keys", "rsa_public.pem")


class CannotCheck(Exception):
    """A file or the public key is missing or unreadable. The message names the file only."""


def _read(path, label):
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        raise CannotCheck(f"{label} not found or not readable: {os.path.basename(path)}") from None


def verify_report(pdf_path, sig_path, public_key_path=DEFAULT_PUBLIC_KEY):
    """True if the signature matches the PDF, False if it does not.
    Raises CannotCheck if a file or the public key is missing or unreadable."""
    pdf_bytes = _read(pdf_path, "report")
    signature = _read(sig_path, "signature")
    try:
        public_key = RSA.import_key(_read(public_key_path, "public key"))
    except (ValueError, IndexError, TypeError):
        raise CannotCheck("public key not readable") from None
    if public_key.has_private():
        raise CannotCheck("expected the PUBLIC key, got a private key")
    try:
        pss.new(public_key).verify(SHA256.new(pdf_bytes), signature)
        return True
    except (ValueError, TypeError):
        return False


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check a signed audit report against its .sig file.")
    parser.add_argument("pdf")
    parser.add_argument("sig")
    parser.add_argument("--public-key", default=DEFAULT_PUBLIC_KEY)
    args = parser.parse_args(argv)
    try:
        valid = verify_report(args.pdf, args.sig, args.public_key)
    except CannotCheck as e:
        print(f"INVALID: cannot check ({e})")
        return 2
    print("VALID" if valid else "INVALID: signature does not match")
    return 0 if valid else 1


if __name__ == "__main__":
    sys.exit(main())
