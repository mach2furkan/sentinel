"""Second factor of the sign-in: time-based one-time codes (RFC 6238) and single-use recovery codes.

Any authenticator application works with it: SHA-1, six digits, thirty seconds. The shared secret has
to be readable by the server, so it cannot be stored as a digest. It is stored masked with a key
derived from SENTINEL_SECRET_KEY; a copy of the database alone therefore does not yield codes.
"""

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

from .config import get_settings

STEP_SECONDS = 30
DIGITS = 6
SECRET_BYTES = 20
NONCE_BYTES = 16
RECOVERY_CODES = 8
# Codes of the neighbouring steps are accepted too: phone clocks are never exact.
DRIFT_STEPS = 1


def new_secret() -> bytes:
    return secrets.token_bytes(SECRET_BYTES)


def _mask(nonce: bytes) -> bytes:
    return hmac.new(get_settings().secret_key.encode(), b"sentinel-totp" + nonce, hashlib.sha256).digest()[:SECRET_BYTES]


def seal(secret: bytes) -> str:
    nonce = secrets.token_bytes(NONCE_BYTES)
    return (nonce + bytes(a ^ b for a, b in zip(secret, _mask(nonce), strict=True))).hex()


def unseal(stored: str) -> bytes:
    raw = bytes.fromhex(stored)
    nonce, body = raw[:NONCE_BYTES], raw[NONCE_BYTES:]
    return bytes(a ^ b for a, b in zip(body, _mask(nonce), strict=True))


def encoded(secret: bytes) -> str:
    """The secret the way authenticator applications take it by hand."""
    return base64.b32encode(secret).decode().rstrip("=")


def provisioning_uri(secret: bytes, username: str) -> str:
    label = quote(f"Sentinel:{username}")
    return f"otpauth://totp/{label}?secret={encoded(secret)}&issuer=Sentinel&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}"


def code_at(secret: bytes, step: int) -> str:
    digest = hmac.new(secret, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10**DIGITS).zfill(DIGITS)


def matching_step(secret: bytes, code: str, last_step: int, now: float | None = None) -> int | None:
    """The time step a code belongs to, or None. Steps up to last_step were used and are not accepted again."""
    current = int((time.time() if now is None else now) // STEP_SECONDS)
    code = "".join(code.split())
    found = None
    for step in range(current - DRIFT_STEPS, current + DRIFT_STEPS + 1):
        if hmac.compare_digest(code_at(secret, step).encode(), code.encode()) and step > last_step:
            found = step
    return found


def _normalized(code: str) -> str:
    return "".join(char for char in code.lower() if char.isalnum())


def recovery_digest(code: str) -> str:
    return hashlib.sha256(_normalized(code).encode()).hexdigest()


def new_recovery_codes() -> list[str]:
    # 50 bits each: far beyond what the sign-in lockout leaves an attacker to try.
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    codes = ["".join(secrets.choice(alphabet) for _ in range(10)) for _ in range(RECOVERY_CODES)]
    return [f"{code[:5]}-{code[5:]}" for code in codes]
