from __future__ import annotations

from typing import Any

from ..auth import DEFAULT_WEBHOOK_MAX_AGE_SECONDS, verify_webhook_signature
from ..http import HttpClient
from ..validation import assert_uuid


class WebhooksResource:
    def __init__(self, http: HttpClient) -> None:
        self._http = http

    def list(self, bucket_id: str | None = None) -> list[dict[str, Any]]:
        if bucket_id:
            assert_uuid(bucket_id, "bucket_id")
        res = self._http.request(
            "GET",
            "storage/webhooks",
            params={"bucket_id": bucket_id} if bucket_id else None,
        )
        return res if isinstance(res, list) else []

    def test(self, webhook_id: str) -> dict[str, Any]:
        assert_uuid(webhook_id, "webhook_id")
        res = self._http.request("POST", f"storage/webhooks/{webhook_id}/test", unwrap_data=False)
        message = (res or {}).get("message") or "Webhook test completed"
        data = (res or {}).get("data")
        resp = (data or {}).get("response") or {}
        return {
            "success": "successful" in message.lower() and "failed" not in message.lower(),
            "message": message,
            "status_code": resp.get("status_code"),
            "response": resp.get("body"),
            "data": data,
        }

    def verify_signature(
        self,
        payload: str | bytes,
        signature: str,
        secret: str,
        *,
        timestamp: int | None = None,
        max_age_seconds: int = DEFAULT_WEBHOOK_MAX_AGE_SECONDS,
    ) -> bool:
        return verify_webhook_signature(payload, signature, secret, timestamp=timestamp, max_age_seconds=max_age_seconds)
