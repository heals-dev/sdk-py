"""The language-neutral signal fingerprint, the same in every heals probe."""

import hashlib


def fingerprint(patient: str, kind: str, source: str, subject: str) -> str:
    """The first 16 hex characters of SHA-256 over the four fields joined by 0x1F."""
    joined = "\x1f".join((patient, kind, source, subject)).encode()
    return hashlib.sha256(joined).hexdigest()[:16]
