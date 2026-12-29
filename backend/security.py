"""Cryptographic primitives, password hashing, and DLP/PII redaction for AEGIS.

Design goals:
- Zero mandatory third-party dependencies so `python run_demo.py` works everywhere.
- Honest cipher reporting: uses real AES-256-GCM when `cryptography` is installed,
  or an Encrypt-then-MAC HMAC-SHA256 CTR envelope (AEGIS-ENV-HMAC256) using Python
  stdlib when `cryptography` is absent. The exact active cipher is surfaced in /api/health.
- Fail-closed tamper detection: every encrypted blob verifies an authentication tag
  before returning plaintext.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
from dataclasses import dataclass
from pathlib import Path

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore

    _HAS_AESGCM = True
except Exception:
    AESGCM = None  # type: ignore
    _HAS_AESGCM = False

PBKDF2_ITERATIONS = 240_000
MAGIC_AES = b"AEG1"
MAGIC_HMAC = b"AEG2"
KEY_BYTES = 32
NONCE_BYTES = 12
TAG_BYTES = 32


def active_cipher_name() -> str:
    return "AES-256-GCM" if _HAS_AESGCM else "HMAC-SHA256-CTR"


def load_or_create_master_key(key_path: Path) -> bytes:
    """Load the local vault master key (or override via AEGIS_MASTER_KEY hex env var)."""
    env_key = os.getenv("AEGIS_MASTER_KEY", "").strip()
    if env_key:
        raw = bytes.fromhex(env_key)
        if len(raw) != KEY_BYTES:
            raise ValueError("AEGIS_MASTER_KEY must be a 64-character hex string (32 bytes).")
        return raw

    if key_path.is_file():
        data = key_path.read_bytes().strip()
        try:
            raw = bytes.fromhex(data.decode("ascii"))
            if len(raw) == KEY_BYTES:
                return raw
        except (ValueError, UnicodeDecodeError):
            pass

    key_path.parent.mkdir(parents=True, exist_ok=True)
    raw = secrets.token_bytes(KEY_BYTES)
    key_path.write_text(raw.hex(), encoding="ascii")
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return raw


def _derive_subkey(master_key: bytes, purpose: str) -> bytes:
    return hmac.new(master_key, purpose.encode("utf-8"), hashlib.sha256).digest()


def _ctr_keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    """Generate a deterministic SHA-256 counter-mode keystream."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hashlib.sha256(enc_key + nonce + counter.to_bytes(8, "big")).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def encrypt_bytes(plaintext: bytes, master_key: bytes, context: bytes = b"vault") -> tuple[bytes, str]:
    """Encrypt bytes with Encrypt-then-MAC authentication. Returns (envelope, cipher_name)."""
    if _HAS_AESGCM and AESGCM is not None:
        key = _derive_subkey(master_key, "aegis-aesgcm-v1")
        nonce = secrets.token_bytes(NONCE_BYTES)
        ct = AESGCM(key).encrypt(nonce, plaintext, context)
        return MAGIC_AES + nonce + ct, "AES-256-GCM"

    enc_key = _derive_subkey(master_key, "aegis-ctr-enc-v1")
    mac_key = _derive_subkey(master_key, "aegis-ctr-mac-v1")
    nonce = secrets.token_bytes(16)
    stream = _ctr_keystream(enc_key, nonce, len(plaintext))
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, stream))
    tag = hmac.new(mac_key, MAGIC_HMAC + nonce + context + ciphertext, hashlib.sha256).digest()
    return MAGIC_HMAC + nonce + tag + ciphertext, "HMAC-SHA256-CTR"


def decrypt_bytes(envelope: bytes, master_key: bytes, context: bytes = b"vault") -> bytes:
    """Decrypt and verify an AEGIS encrypted envelope."""
    if envelope.startswith(MAGIC_AES):
        if not _HAS_AESGCM or AESGCM is None:
            raise RuntimeError("Envelope requires `cryptography` (AES-256-GCM) to decrypt.")
        key = _derive_subkey(master_key, "aegis-aesgcm-v1")
        nonce = envelope[4 : 4 + NONCE_BYTES]
        ct = envelope[4 + NONCE_BYTES :]
        return AESGCM(key).decrypt(nonce, ct, context)

    if envelope.startswith(MAGIC_HMAC):
        if len(envelope) < 4 + 16 + TAG_BYTES:
            raise ValueError("Corrupted encrypted envelope.")
        nonce = envelope[4:20]
        tag = envelope[20 : 20 + TAG_BYTES]
        ciphertext = envelope[20 + TAG_BYTES :]
        enc_key = _derive_subkey(master_key, "aegis-ctr-enc-v1")
        mac_key = _derive_subkey(master_key, "aegis-ctr-mac-v1")
        expected = hmac.new(mac_key, MAGIC_HMAC + nonce + context + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected):
            raise ValueError("Encrypted envelope authentication tag mismatch (tampering or wrong key).")
        stream = _ctr_keystream(enc_key, nonce, len(ciphertext))
        return bytes(a ^ b for a, b in zip(ciphertext, stream))

    raise ValueError("Unknown encrypted envelope format.")


def password_digest(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS).hex()


def verify_password(password: str, salt_hex: str, expected_hash: str) -> bool:
    computed = password_digest(password, bytes.fromhex(salt_hex))
    return hmac.compare_digest(computed, expected_hash)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def sha256_hex(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


# ---- Pre-Inference DLP / Sensitive Entity Redaction ----

_DLP_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("API_KEY", re.compile(r"\b(?:sk-[a-zA-Z0-9_-]{16,}|ghp_[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[a-zA-Z0-9-]{16,})\b")),
    ("SECRET", re.compile(r"(?i)(?:password|passwd|api[_-]?key|secret|token)\s*[:=]\s*['\"]?([^\s'\";,]{6,})")),
    ("EMAIL", re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")),
    ("IPV4", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
    ("PHONE", re.compile(r"(?<!\w)(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?!\w)")),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("PAN", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")),
]


@dataclass
class RedactionResult:
    text: str
    counts: dict[str, int]
    total: int


def redact_sensitive_text(text: str) -> RedactionResult:
    """Mask PII and credential-like strings before inference."""
    counts: dict[str, int] = {}
    redacted = text

    for label, pattern in _DLP_PATTERNS:
        if label == "SECRET":
            def _sub_secret(match: re.Match[str], tag: str = label) -> str:
                counts[tag] = counts.get(tag, 0) + 1
                full = match.group(0)
                secret_val = match.group(1)
                idx = full.rfind(secret_val)
                if idx == -1:
                    return f"[REDACTED:{tag}]"
                return f"{full[:idx]}[REDACTED:{tag}]{full[idx + len(secret_val):]}"

            redacted = pattern.sub(_sub_secret, redacted)
        else:
            def _sub_general(_match: re.Match[str], tag: str = label) -> str:
                counts[tag] = counts.get(tag, 0) + 1
                return f"[REDACTED:{tag}]"

            redacted = pattern.sub(_sub_general, redacted)

    return RedactionResult(text=redacted, counts=counts, total=sum(counts.values()))


def scan_sensitive_entities(text: str) -> dict[str, int]:
    """Count sensitive entities without modifying the original text."""
    return redact_sensitive_text(text).counts
