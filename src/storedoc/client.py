from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse

import httpx

from .errors import StoreDocAuthenticationError, StoreDocError
from .http import LOCAL_HOSTS, HttpClient
from .resources import BucketsResource, ObjectsResource, WebhooksResource


@dataclass
class StoreDocConfig:
    api_url: str
    access_key_id: str | None = None
    secret_key: str | None = None
    token: str | None = None
    auth_mode: str = "hmac"
    timeout: float = 60.0
    connect_timeout: float = 10.0
    max_retries: int = 2
    retry_delay_ms: int = 500
    verify_ssl: bool = True

    def __post_init__(self) -> None:
        raw_url = (self.api_url or "").strip()
        if not raw_url:
            raise StoreDocError('StoreDoc configuration requires a non-empty "api_url".', 0, "INVALID_CONFIG")

        parsed = urlparse(raw_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise StoreDocError(
                "Invalid api_url: expected an absolute HTTP(S) URL without credentials, query, or fragment.",
                0,
                "INVALID_CONFIG",
            )
        if parsed.scheme == "http" and (parsed.hostname or "").lower() not in LOCAL_HOSTS:
            raise StoreDocError("Insecure api_url: HTTPS is required for non-local hosts.", 0, "INVALID_CONFIG")

        if self.auth_mode not in ("hmac", "api_key", "bearer"):
            raise StoreDocError('Invalid auth_mode: expected "hmac", "api_key", or "bearer".', 0, "INVALID_CONFIG")

        if self.auth_mode == "bearer":
            if not self.token or not self.token.strip():
                raise StoreDocAuthenticationError('Bearer token is required when auth_mode is "bearer".')
        elif (not self.access_key_id or not self.access_key_id.strip() or not self.secret_key or not self.secret_key.strip()) and (
            not self.token or not self.token.strip()
        ):
            raise StoreDocAuthenticationError("StoreDoc access_key_id and secret_key are required for authentication.")


class StoreDocClient:
    def __init__(self, config: StoreDocConfig, *, http_client: httpx.Client | None = None) -> None:
        self.http = HttpClient(config, client=http_client)
        self.buckets = BucketsResource(self.http)
        self.objects = ObjectsResource(self.http)
        self.webhooks = WebhooksResource(self.http)

    def close(self) -> None:
        self.http.close()

    def __enter__(self) -> StoreDocClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
