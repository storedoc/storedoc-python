# StoreDoc Python SDK (`storedoc`)

Official **Python 3.10+** SDK for StoreDoc S3-compatible Cloud Storage. Built with `httpx` for **FastAPI, Django, Flask, AI/ML pipelines**, and standalone Python scripts.

## Installation

```bash
pip install storedoc
```

## Quickstart

```python
import os
from storedoc import StoreDocClient, StoreDocConfig

config = StoreDocConfig(
    api_url="https://api.yourdomain.com/api",
    access_key_id=os.environ["STOREDOC_ACCESS_KEY_ID"],
    secret_key=os.environ["STOREDOC_SECRET_KEY"],
    auth_mode="hmac",  # "hmac" (default) | "api_key" | "bearer"
)

with StoreDocClient(config) as client:
    # 1. Upload a local file (streamed)
    uploaded = client.objects.upload_file(
        "bucket-uuid",
        "./invoice.pdf",
        path="invoices/2026/INV-001.pdf",
        visibility="private",
    )

    # 2. Generate a temporary signed download URL (valid for 30 minutes)
    presigned = client.objects.presign_url(uploaded["id"], minutes=30)
    print("Download URL:", presigned["url"])

    # 3. Stream download atomically to disk
    client.objects.download_to_file(uploaded["id"], "./downloaded.pdf")
```

## Chunked Upload (Large Files)

```python
result = client.objects.upload_chunked_file(
    "bucket-uuid",
    "./large-video.mp4",
    path="videos/large-video.mp4",
    content_type="video/mp4",
    on_progress=lambda p: print(f"{p['percent']}% ({p['chunks_received']}/{p['total_chunks']})"),
)
```

## Webhook Verification

```python
from storedoc import verify_webhook_signature

is_valid = verify_webhook_signature(
    raw_body_bytes,
    signature_header,
    "whsec_...",
    timestamp=int(timestamp_header),
    max_age_seconds=300,
)
```
