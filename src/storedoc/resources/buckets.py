from __future__ import annotations

from typing import Any

from ..errors import StoreDocValidationError
from ..http import HttpClient
from ..validation import assert_uuid


class BucketsResource:
    def __init__(self, http: HttpClient) -> None:
        self._http = http

    def list(self) -> list[dict[str, Any]]:
        res = self._http.request("GET", "storage/buckets")
        return res if isinstance(res, list) else []

    def get(self, bucket_id: str) -> dict[str, Any]:
        assert_uuid(bucket_id, "bucket_id")
        return self._http.request("GET", f"storage/buckets/{bucket_id}")

    def create(
        self,
        name: str,
        *,
        visibility: str = "private",
        region: str = "us-east-1",
        description: str | None = None,
        versioning_enabled: bool | None = None,
        encryption_enabled: bool | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "name": name,
            "visibility": visibility,
            "region": region,
        }
        if description is not None:
            body["description"] = description
        if versioning_enabled is not None:
            body["versioning_enabled"] = versioning_enabled
        if encryption_enabled is not None:
            body["encryption_enabled"] = encryption_enabled
        return self._http.request("POST", "storage/buckets", json_body=body)

    def delete(self, bucket_id: str) -> dict[str, Any]:
        assert_uuid(bucket_id, "bucket_id")
        return self._http.request("DELETE", f"storage/buckets/{bucket_id}")

    def stats(self, bucket_id: str, days: int = 30) -> dict[str, Any]:
        assert_uuid(bucket_id, "bucket_id")
        if not isinstance(days, int) or days < 1 or days > 365:
            raise StoreDocValidationError("Invalid days: expected an integer between 1 and 365.")
        return self._http.request("GET", f"storage/buckets/{bucket_id}/stats", params={"days": days})

    def verify_domain(self, bucket_id: str, domain: str | None = None) -> dict[str, Any]:
        assert_uuid(bucket_id, "bucket_id")
        try:
            return self._http.request(
                "POST",
                f"storage/buckets/{bucket_id}/verify-domain",
                json_body={"domain": domain},
            )
        except StoreDocValidationError as exc:
            return {
                "success": False,
                "verified": False,
                "domain": domain or "",
                "message": exc.message,
            }
