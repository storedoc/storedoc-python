from __future__ import annotations

import hashlib
import math
import os
import secrets
from pathlib import Path
from typing import Any, Callable

from ..errors import StoreDocError, StoreDocValidationError
from ..http import HttpClient
from ..validation import (
    DEFAULT_CHUNK_SIZE,
    assert_chunk_size,
    assert_metadata_key,
    assert_presign_minutes,
    assert_uuid,
    normalize_object_path,
)


class ObjectsResource:
    def __init__(self, http: HttpClient) -> None:
        self._http = http

    def list(self, bucket_id: str, **params: Any) -> dict[str, Any]:
        assert_uuid(bucket_id, "bucket_id")
        return self._http.request(
            "GET",
            f"storage/buckets/{bucket_id}/objects",
            params=params or None,
            unwrap_data=False,
        )

    def get(self, object_id: str) -> dict[str, Any]:
        assert_uuid(object_id, "object_id")
        return self._http.request("GET", f"storage/objects/{object_id}")

    def upload_bytes(
        self,
        bucket_id: str,
        content: bytes,
        *,
        path: str = "file.bin",
        content_type: str = "application/octet-stream",
        visibility: str | None = None,
        folder_id: str | None = None,
        custom_metadata: dict[str, str] | None = None,
        tags: list[str] | None = None,
    ) -> dict[str, Any]:
        assert_uuid(bucket_id, "bucket_id")
        remote_path = normalize_object_path(path)
        filename = os.path.basename(remote_path)
        data = self._build_upload_fields(bucket_id, remote_path, visibility, folder_id, custom_metadata, tags)
        return self._http.request(
            "POST",
            "storage/upload",
            data=data,
            files={"file": (filename, content, content_type)},
        )

    def upload_file(
        self,
        bucket_id: str,
        local_path: str | Path,
        *,
        path: str | None = None,
        content_type: str = "application/octet-stream",
        visibility: str | None = None,
        folder_id: str | None = None,
        custom_metadata: dict[str, str] | None = None,
        tags: list[str] | None = None,
    ) -> dict[str, Any]:
        assert_uuid(bucket_id, "bucket_id")
        p = Path(local_path)
        if not p.is_file():
            raise StoreDocValidationError(f"Local file not found: {p}")
        remote_path = normalize_object_path(path or p.name)
        filename = os.path.basename(remote_path)
        data = self._build_upload_fields(bucket_id, remote_path, visibility, folder_id, custom_metadata, tags)
        with p.open("rb") as fh:
            return self._http.request(
                "POST",
                "storage/upload",
                data=data,
                files={"file": (filename, fh, content_type)},
            )

    def download_bytes(self, object_id: str) -> bytes:
        assert_uuid(object_id, "object_id")
        ctx, resp = self._http.download_stream(f"storage/objects/{object_id}/download")
        try:
            data = resp.read()
            expected = resp.headers.get("content-length")
            if expected is not None and expected.isdigit() and len(data) != int(expected):
                raise StoreDocError(f"Incomplete download: expected {expected} bytes, received {len(data)}.", 502, "SIZE_MISMATCH")
            return data
        finally:
            ctx.__exit__(None, None, None)

    def download_to_file(self, object_id: str, destination_path: str | Path) -> None:
        assert_uuid(object_id, "object_id")
        dest = Path(destination_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        temp_path = dest.with_name(f"{dest.name}.part-{os.getpid()}-{secrets.token_hex(6)}")

        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY

        fd = os.open(temp_path, flags, 0o600)
        ctx, resp = self._http.download_stream(f"storage/objects/{object_id}/download")
        try:
            with os.fdopen(fd, "wb") as out:
                for chunk in resp.iter_bytes(chunk_size=1024 * 64):
                    out.write(chunk)
            expected = resp.headers.get("content-length")
            actual = temp_path.stat().st_size
            if expected is not None and expected.isdigit() and actual != int(expected):
                raise StoreDocError(f"Incomplete download: expected {expected} bytes, received {actual}.", 502, "SIZE_MISMATCH")
            os.replace(temp_path, dest)
        except BaseException:
            if temp_path.exists():
                temp_path.unlink(missing_ok=True)
            raise
        finally:
            ctx.__exit__(None, None, None)

    def delete(self, object_id: str) -> dict[str, Any]:
        assert_uuid(object_id, "object_id")
        return self._http.request("DELETE", f"storage/objects/{object_id}")

    def presign_url(self, object_id: str, *, minutes: int = 60, action: str = "download", restrict_ip: bool = False) -> dict[str, Any]:
        assert_uuid(object_id, "object_id")
        assert_presign_minutes(minutes)
        return self._http.request(
            "GET",
            f"storage/objects/{object_id}/presigned-url",
            params={"expires_in": minutes, "action": action, "restrict_ip": 1 if restrict_ip else 0},
        )

    def get_presigned_upload_url(
        self,
        bucket_id: str,
        *,
        filename: str,
        file_size: int,
        mime_type: str | None = None,
        expires_in: int = 60,
    ) -> dict[str, Any]:
        assert_uuid(bucket_id, "bucket_id")
        if not filename.strip():
            raise StoreDocValidationError("Invalid filename: a non-empty filename is required.")
        if not isinstance(file_size, int) or file_size < 1:
            raise StoreDocValidationError("Invalid file_size: expected a positive integer.")
        if not isinstance(expires_in, int) or expires_in < 5 or expires_in > 1440:
            raise StoreDocValidationError("Invalid expires_in: expected an integer between 5 and 1440.")

        res = self._http.request(
            "POST",
            "storage/upload/presigned",
            json_body={
                "bucket_id": bucket_id,
                "filename": filename,
                "mime_type": mime_type,
                "file_size": file_size,
                "expires_in": expires_in,
            },
        )
        upload_url = res.get("upload_url") or res.get("url")
        if not isinstance(upload_url, str) or not upload_url:
            raise StoreDocError("StoreDoc returned a presigned upload response without upload_url.", 502, "INVALID_RESPONSE")
        res["upload_url"] = upload_url
        res["url"] = upload_url
        return res

    def upload_chunked_file(
        self,
        bucket_id: str,
        local_path: str | Path,
        *,
        path: str | None = None,
        content_type: str = "application/octet-stream",
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        assert_uuid(bucket_id, "bucket_id")
        assert_chunk_size(chunk_size)
        p = Path(local_path)
        if not p.is_file():
            raise StoreDocValidationError(f"Local file not found: {p}")

        total_size = p.stat().st_size
        if total_size < 1:
            raise StoreDocValidationError("Chunked uploads require a non-empty file.")

        remote_path = normalize_object_path(path) if path else None
        filename = os.path.basename(remote_path) if remote_path else p.name

        init = self._http.request(
            "POST",
            "storage/upload/chunked/initiate",
            json_body={
                "bucket_id": bucket_id,
                "filename": filename,
                "path": remote_path,
                "mime_type": content_type,
                "total_size": total_size,
                "chunk_size": chunk_size,
            },
        )
        upload_id = init.get("upload_id")
        if not isinstance(upload_id, str) or not upload_id:
            raise StoreDocError("StoreDoc returned a chunked-upload response without upload_id.", 502, "INVALID_RESPONSE")

        actual_chunk_size = int(init.get("chunk_size") or chunk_size)
        total_chunks = int(init.get("total_chunks") or math.ceil(total_size / actual_chunk_size))

        bytes_uploaded = 0
        try:
            with p.open("rb") as fh:
                for chunk_num in range(total_chunks):
                    offset = chunk_num * actual_chunk_size
                    fh.seek(offset)
                    slice_bytes = fh.read(min(actual_chunk_size, total_size - offset))
                    md5_hex = hashlib.md5(slice_bytes).hexdigest()  # noqa: S324

                    self._http.request(
                        "POST",
                        "storage/upload/chunked/chunk",
                        data={
                            "upload_id": upload_id,
                            "chunk_number": str(chunk_num),
                            "checksum": md5_hex,
                        },
                        files={"chunk": (f"chunk_{chunk_num}", slice_bytes, "application/octet-stream")},
                    )
                    bytes_uploaded += len(slice_bytes)
                    if on_progress is not None:
                        on_progress({
                            "chunk_number": chunk_num,
                            "chunks_received": chunk_num + 1,
                            "total_chunks": total_chunks,
                            "percent": round((bytes_uploaded / total_size) * 100),
                            "bytes_uploaded": bytes_uploaded,
                            "total_bytes": total_size,
                        })

            sha256 = hashlib.sha256()
            with p.open("rb") as fh:
                while block := fh.read(1024 * 1024):
                    sha256.update(block)

            return self._http.request(
                "POST",
                "storage/upload/chunked/complete",
                json_body={"upload_id": upload_id, "checksum": sha256.hexdigest()},
            )
        except BaseException:
            try:
                self._http.request("POST", "storage/upload/chunked/abort", json_body={"upload_id": upload_id})
            except Exception:
                pass
            raise

    @staticmethod
    def _build_upload_fields(
        bucket_id: str,
        remote_path: str,
        visibility: str | None,
        folder_id: str | None,
        custom_metadata: dict[str, str] | None,
        tags: list[str] | None,
    ) -> list[tuple[str, str]]:
        fields: list[tuple[str, str]] = [("bucket_id", bucket_id), ("path", remote_path)]
        if visibility:
            fields.append(("visibility", visibility))
        if folder_id:
            fields.append(("folder_id", folder_id))
        if custom_metadata:
            for k, v in custom_metadata.items():
                assert_metadata_key(k)
                fields.append((f"custom_metadata[{k}]", str(v)))
        if tags:
            for tag in tags:
                if not isinstance(tag, str) or len(tag) > 128:
                    raise StoreDocValidationError("Invalid tag: tags must be strings of at most 128 characters.")
                fields.append(("tags[]", tag))
        return fields
