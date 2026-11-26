from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time
from typing import TYPE_CHECKING

from .errors import StoreDocAuthenticationError, StoreDocValidationError

if TYPE_CHECKING:
    from .client import StoreDocConfig

NONCE_BYTES = 16
NONCE_RE = re.compile(r"^[a-f0-9]{32}$", re.IGNORECASE)
HEX64_RE = re.compile(r"^[a-f0-9]{64}$", re.IGNORECASE)
DEFAULT_WEBHOOK_MAX_AGE_SECONDS = 300


def generate_nonce() -> str:
    return secrets.token_hex(NONCE_BYTES)


def canonicalize_uri(uri: str) -> str:
    if "?" in uri:
        path, query = uri.split("?", 1)
        query = "?" + query
    else:
        path, query = uri, ""

    path = re.sub(r"^/api(?=/|$)", "", path).lstrip("/")
    return f"{path}{query}"


def build_canonical_string(method: str, uri: str, timestamp: int | str, nonce: str) -> str:
    return f"{method.upper()}\n{canonicalize_uri(uri)}\n{timestamp}\n{nonce}"


def generate_hmac_signature(
    method: str,
    uri: str,
    timestamp: int | str,
    secret_key: str,
    nonce: str,
) -> str:
    if not isinstance(nonce, str) or not NONCE_RE.match(nonce):
        raise StoreDocValidationError("Invalid nonce: expected exactly 32 hexadecimal characters.")
    if not secret_key:
        raise StoreDocAuthenticationError("A secret key is required to sign a StoreDoc request.")

    canonical = build_canonical_string(method, uri, timestamp, nonce).encode("utf-8")
    return hmac.new(secret_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()


def build_auth_headers(method: str, uri: str, config: StoreDocConfig) -> dict[str, str]:
    if config.auth_mode == "bearer":
        if not config.token or not config.token.strip():
            raise StoreDocAuthenticationError('Bearer token is required when auth_mode is "bearer".')
        return {"Authorization": f"Bearer {config.token.strip()}"}

    access_key = (config.access_key_id or "").strip()
    secret_key = (config.secret_key or "").strip()

    if not access_key or not secret_key:
        if config.token and config.token.strip():
            return {"Authorization": f"Bearer {config.token.strip()}"}
        raise StoreDocAuthenticationError("StoreDoc access_key_id and secret_key are required for authentication.")

    if config.auth_mode == "api_key":
        return {"X-Api-Key": f"{access_key}:{secret_key}"}

    timestamp = str(int(time.time()))
    nonce = generate_nonce()
    signature = generate_hmac_signature(method, uri, timestamp, secret_key, nonce)
    return {
        "Authorization": f"HMAC-SHA256 Credential={access_key}, Timestamp={timestamp}, Nonce={nonce}, Signature={signature}"
    }


def verify_webhook_signature(
    payload: str | bytes,
    signature: str,
    secret: str,
    timestamp: int | None = None,
    max_age_seconds: int = DEFAULT_WEBHOOK_MAX_AGE_SECONDS,
    now: int | None = None,
) -> bool:
    if not signature or not secret:
        return False

    normalized = re.sub(r"^sha256=", "", signature.strip(), flags=re.IGNORECASE)
    if not HEX64_RE.match(normalized):
        return False

    body = payload.encode("utf-8") if isinstance(payload, str) else payload
    expected = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected.lower(), normalized.lower()):
        return False

    if timestamp is not None:
        if max_age_seconds <= 0:
            return False
        current = now if now is not None else int(time.time())
        if abs(current - timestamp) > max_age_seconds:
            return False

    return True
