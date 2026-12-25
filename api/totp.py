"""Pure-Python RFC 6238 TOTP (2FA) helper with zero external dependencies."""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote


def generate_totp_secret(length_bytes: int = 20) -> str:
    """Generate a base32-encoded TOTP secret."""
    raw = secrets.token_bytes(length_bytes)
    return base64.b32encode(raw).decode('ascii').rstrip('=')


def _totp_at(secret: str, counter: int, digits: int = 6) -> str:
    padded = secret.upper() + '=' * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    msg = struct.pack('>Q', counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code_int).zfill(digits)


def verify_totp(secret: str, code: str, window: int = 1, step: int = 30) -> bool:
    """Verify a 6-digit TOTP code within ±`window` time steps."""
    if not secret or not code:
        return False
    cleaned = code.strip().replace(' ', '')
    if not cleaned.isascii() or not cleaned.isdigit() or len(cleaned) != 6:
        return False
    now_counter = int(time.time()) // step
    for delta in range(-window, window + 1):
        expected = _totp_at(secret, now_counter + delta)
        if hmac.compare_digest(expected, cleaned):
            return True
    return False


def get_totp_uri(secret: str, username: str, issuer: str = 'timetravel') -> str:
    """Build an otpauth:// URI for authenticator apps."""
    label = quote(f'{issuer}:{username}')
    return f'otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30'
