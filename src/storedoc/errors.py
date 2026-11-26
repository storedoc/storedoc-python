from __future__ import annotations

import re
from typing import Any

SENSITIVE_KEY_RE = re.compile(
    r"secret|password|passphrase|authorization|api[-_]?key|api[-_]?secret|"
    r"access[-_]?token|refresh[-_]?token|token|signature|credential|"
    r"private[-_]?key|cookie|session|bearer",
    re.IGNORECASE,
)

MAX_REDACTION_DEPTH = 12
MAX_REDACTION_STRING_LENGTH = 2000


class StoreDocError(Exception):
    def __init__(
        self,
        message: str,
        status: int = 0,
        code: str | None = None,
        data: Any = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status = status
        self.code = code
        self.data = data


class StoreDocAuthenticationError(StoreDocError):
    def __init__(self, message: str = "Invalid or missing StoreDoc credentials", data: Any = None) -> None:
        super().__init__(message, status=401, code="UNAUTHORIZED", data=data)


class StoreDocForbiddenError(StoreDocError):
    def __init__(self, message: str = "Access forbidden to requested StoreDoc resource", data: Any = None) -> None:
        super().__init__(message, status=403, code="FORBIDDEN", data=data)


class StoreDocNotFoundError(StoreDocError):
    def __init__(self, message: str = "StoreDoc resource not found", data: Any = None) -> None:
        super().__init__(message, status=404, code="NOT_FOUND", data=data)


class StoreDocValidationError(StoreDocError):
    def __init__(
        self,
        message: str = "StoreDoc validation failed",
        errors: dict[str, list[str]] | None = None,
        data: Any = None,
    ) -> None:
        super().__init__(message, status=422, code="VALIDATION_ERROR", data=data)
        self.errors = errors


class StoreDocRateLimitError(StoreDocError):
    def __init__(self, message: str = "StoreDoc rate limit exceeded", data: Any = None) -> None:
        super().__init__(message, status=429, code="RATE_LIMITED", data=data)


def redact_sensitive(data: Any) -> Any:
    seen: set[int] = set()

    def walk(value: Any, depth: int) -> Any:
        if isinstance(value, str):
            if len(value) > MAX_REDACTION_STRING_LENGTH:
                return f"{value[:MAX_REDACTION_STRING_LENGTH]}[TRUNCATED]"
            return value
        if value is None or isinstance(value, (bool, int, float)):
            return value
        if depth > MAX_REDACTION_DEPTH:
            return "[MAX_DEPTH]"
        if isinstance(value, (bytes, bytearray)):
            return f"[Binary data: {len(value)} bytes]"

        obj_id = id(value)
        if obj_id in seen:
            return "[Circular]"

        if isinstance(value, list):
            seen.add(obj_id)
            out = [walk(item, depth + 1) for item in value]
            seen.discard(obj_id)
            return out

        if isinstance(value, dict):
            seen.add(obj_id)
            out_dict: dict[str, Any] = {}
            for k, v in value.items():
                key_str = str(k)
                out_dict[key_str] = "[REDACTED]" if SENSITIVE_KEY_RE.search(key_str) else walk(v, depth + 1)
            seen.discard(obj_id)
            return out_dict

        return str(value)[:MAX_REDACTION_STRING_LENGTH]

    return walk(data, 0)
