# app/common/utils.py
"""Helper signatures: now_ms, b64e, b64d, sha256_hex."""

import base64
import hashlib
import time


def now_ms() -> int:
    """Current time in Unix milliseconds."""
    return int(time.time() * 1000)


def b64e(b: bytes) -> str:
    """Base64 encode bytes → ASCII string."""
    return base64.b64encode(b).decode("ascii")


def b64d(s: str) -> bytes:
    """Base64 decode ASCII string → bytes."""
    return base64.b64decode(s.encode("ascii"))


def sha256_hex(data: bytes) -> str:
    """Return hex-encoded SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()
