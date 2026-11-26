from __future__ import annotations

import re

from .errors import StoreDocValidationError

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
METADATA_KEY_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")

DEFAULT_CHUNK_SIZE = 5 * 1024 * 1024
MIN_CHUNK_SIZE = 5 * 1024 * 1024
MAX_CHUNK_SIZE = 100 * 1024 * 1024


def assert_uuid(value: str, field: str) -> None:
    if not isinstance(value, str) or not UUID_RE.match(value):
        raise StoreDocValidationError(f"Invalid {field}: expected a valid UUID.")


def normalize_object_path(path: str) -> str:
    clean = path.strip().replace("\\", "/").lstrip("/")
    if not clean:
        raise StoreDocValidationError("Invalid object path: path cannot be empty.")
    if ".." in clean.split("/"):
        raise StoreDocValidationError("Invalid object path: path traversal ('..') is not allowed.")
    return clean


def assert_metadata_key(key: str) -> None:
    if not isinstance(key, str) or not METADATA_KEY_RE.match(key):
        raise StoreDocValidationError(
            f"Invalid metadata key '{key}': must be 1-64 alphanumeric, '_' or '-' characters."
        )


def assert_presign_minutes(minutes: int) -> None:
    if not isinstance(minutes, int) or minutes < 1 or minutes > 10080:
        raise StoreDocValidationError("Invalid presign minutes: expected an integer between 1 and 10080.")


def assert_chunk_size(chunk_size: int) -> None:
    if not isinstance(chunk_size, int) or chunk_size < MIN_CHUNK_SIZE or chunk_size > MAX_CHUNK_SIZE:
        raise StoreDocValidationError("Invalid chunk_size: expected between 5MB and 100MB.")
