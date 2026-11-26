from __future__ import annotations

import json
import time
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin, urlparse

import httpx

from .auth import build_auth_headers, canonicalize_uri
from .errors import (
    StoreDocAuthenticationError,
    StoreDocError,
    StoreDocForbiddenError,
    StoreDocNotFoundError,
    StoreDocRateLimitError,
    StoreDocValidationError,
    redact_sensitive,
)

if TYPE_CHECKING:
    from .client import StoreDocConfig

SDK_VERSION = "1.0.0"
MAX_RETRY_DELAY_S = 30.0
MAX_ERROR_BYTES = 262144  # 256 KiB
MAX_DOWNLOAD_REDIRECTS = 5
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}


class HttpClient:
    def __init__(self, config: StoreDocConfig, client: httpx.Client | None = None) -> None:
        self.config = config
        self._base_url = config.api_url.rstrip("/") + "/"
        parsed = urlparse(self._base_url)
        self._base_origin = f"{parsed.scheme}://{parsed.netloc}"
        self._owns_client = client is None
        self._client = client or httpx.Client(
            timeout=httpx.Timeout(config.timeout, connect=config.connect_timeout),
            verify=config.verify_ssl,
            follow_redirects=False,
        )

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def _build_url(self, endpoint: str, params: dict[str, Any] | None = None) -> tuple[str, str]:
        clean = endpoint.lstrip("/")
        full_url = urljoin(self._base_url, clean)
        parsed = urlparse(full_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        if origin != self._base_origin:
            raise StoreDocError("Refusing to send an authenticated request to a different origin.", 0, "INVALID_ENDPOINT")

        if params:
            filtered = {k: v for k, v in params.items() if v is not None}
            if filtered:
                req = httpx.Request("GET", full_url, params=filtered)
                full_url = str(req.url)
                parsed = urlparse(full_url)

        target = f"{parsed.path}?{parsed.query}" if parsed.query else parsed.path
        return full_url, canonicalize_uri(target)

    def request(
        self,
        method: str,
        endpoint: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: Any = None,
        data: dict[str, Any] | None = None,
        files: Any = None,
        unwrap_data: bool = True,
    ) -> Any:
        method = method.upper()
        url, sign_uri = self._build_url(endpoint, params)
        is_idempotent = method in {"GET", "HEAD", "PUT", "DELETE"}
        max_attempts = (self.config.max_retries + 1) if is_idempotent else 1

        for attempt in range(1, max_attempts + 1):
            headers = {
                "Accept": "application/json",
                "User-Agent": f"StoreDoc-Python-SDK/{SDK_VERSION}",
                "X-StoreDoc-Client": "python-sdk",
                **build_auth_headers(method, sign_uri, self.config),
            }

            try:
                resp = self._client.request(
                    method,
                    url,
                    headers=headers,
                    json=json_body,
                    data=data,
                    files=files,
                )
            except httpx.TimeoutException as exc:
                if attempt < max_attempts:
                    time.sleep(self._backoff_seconds(attempt))
                    continue
                raise StoreDocError(f"Request timed out: {exc}", 408, "TIMEOUT") from exc
            except httpx.RequestError as exc:
                if attempt < max_attempts:
                    time.sleep(self._backoff_seconds(attempt))
                    continue
                raise StoreDocError(f"Network error: {exc}", 0, "NETWORK_ERROR") from exc

            if 300 <= resp.status_code < 400:
                raise StoreDocError(
                    f"Refusing to follow HTTP redirect (status {resp.status_code}).",
                    resp.status_code,
                    "REDIRECT_REFUSED",
                )

            if 200 <= resp.status_code < 300:
                if resp.status_code in (204, 205) or not resp.content:
                    return None
                try:
                    parsed = resp.json()
                except json.JSONDecodeError as exc:
                    raise StoreDocError("StoreDoc returned a malformed JSON response.", resp.status_code, "INVALID_RESPONSE") from exc
                if unwrap_data and isinstance(parsed, dict) and "data" in parsed and "meta" not in parsed:
                    return parsed["data"]
                return parsed

            is_retryable = resp.status_code in (408, 429) or resp.status_code >= 500
            if attempt < max_attempts and is_retryable:
                time.sleep(self._backoff_seconds(attempt))
                continue

            self._raise_for_response(resp)

        raise StoreDocError("Request failed after retries.", 0, "NETWORK_ERROR")

    def download_stream(self, endpoint: str):
        url, sign_uri = self._build_url(endpoint)
        headers = {
            "Accept": "*/*",
            "User-Agent": f"StoreDoc-Python-SDK/{SDK_VERSION}",
            "X-StoreDoc-Client": "python-sdk",
            **build_auth_headers("GET", sign_uri, self.config),
        }

        current_url = url
        include_auth = True
        for _ in range(MAX_DOWNLOAD_REDIRECTS + 1):
            req_headers = headers if include_auth else {
                "Accept": "*/*",
                "User-Agent": f"StoreDoc-Python-SDK/{SDK_VERSION}",
            }
            ctx = self._client.stream("GET", current_url, headers=req_headers)
            resp = ctx.__enter__()
            if 300 <= resp.status_code < 400:
                location = resp.headers.get("location")
                ctx.__exit__(None, None, None)
                if not location:
                    raise StoreDocError("Download redirect missing Location header.", resp.status_code, "REDIRECT_REFUSED")
                next_url = urljoin(current_url, location)
                parsed = urlparse(next_url)
                if parsed.scheme not in ("http", "https") or (
                    parsed.scheme == "http" and (parsed.hostname or "").lower() not in LOCAL_HOSTS
                ):
                    raise StoreDocError("Refusing download redirect to insecure URL.", resp.status_code, "REDIRECT_REFUSED")
                if f"{parsed.scheme}://{parsed.netloc}" != self._base_origin:
                    include_auth = False
                current_url = next_url
                continue

            if resp.status_code >= 400:
                try:
                    resp.read()
                    self._raise_for_response(resp)
                finally:
                    ctx.__exit__(None, None, None)

            return ctx, resp

        raise StoreDocError("Download exceeded maximum redirects.", 0, "REDIRECT_REFUSED")

    def _backoff_seconds(self, attempt: int) -> float:
        delay = (self.config.retry_delay_ms / 1000.0) * (2 ** max(0, attempt - 1))
        return min(MAX_RETRY_DELAY_S, max(0.0, delay))

    def _raise_for_response(self, resp: httpx.Response) -> None:
        raw = resp.content[:MAX_ERROR_BYTES].decode("utf-8", errors="replace")
        parsed: dict[str, Any] | None = None
        message = f"Request failed with status {resp.status_code}"
        errors: dict[str, list[str]] | None = None

        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                parsed = obj
                candidate = obj.get("message") or obj.get("error")
                if isinstance(candidate, str) and candidate:
                    message = candidate[:2000]
                if isinstance(obj.get("errors"), dict):
                    errors = obj["errors"]
        except json.JSONDecodeError:
            if raw:
                message = raw[:2000]

        redacted = redact_sensitive(parsed) if parsed is not None else None

        if resp.status_code == 401:
            raise StoreDocAuthenticationError(message, redacted)
        if resp.status_code == 403:
            raise StoreDocForbiddenError(message, redacted)
        if resp.status_code == 404:
            raise StoreDocNotFoundError(message, redacted)
        if resp.status_code == 422:
            raise StoreDocValidationError(message, errors=errors, data=redacted)
        if resp.status_code == 429:
            raise StoreDocRateLimitError(message, redacted)
        raise StoreDocError(message, status=resp.status_code, data=redacted)
