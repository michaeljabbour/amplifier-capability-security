"""Fictional report export helper with fixed, unversioned encryption settings."""

CIPHER = "AES-128-CBC"
KDF = "PBKDF2-HMAC-SHA1"
KDF_ITERATIONS = 1000
FORMAT_HEADER = None  # Raw ciphertext only; no version or algorithm identifier


def describe_export_format() -> dict:
    """Return static export settings used for locally saved billing reports."""
    return {
        "cipher": CIPHER,
        "kdf": KDF,
        "iterations": KDF_ITERATIONS,
        "format_header": FORMAT_HEADER,
        "configurable": False,
    }
