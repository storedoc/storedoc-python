import hashlib
import hmac
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from storedoc import (  # noqa: E402
    StoreDocClient,
    StoreDocConfig,
    StoreDocError,
    StoreDocValidationError,
    verify_webhook_signature,
)
from storedoc.auth import canonicalize_uri, generate_hmac_signature, generate_nonce  # noqa: E402
from storedoc.validation import assert_uuid, normalize_object_path  # noqa: E402


class StoreDocPythonSdkTests(unittest.TestCase):
    def test_canonicalizes_uri_like_server(self) -> None:
        self.assertEqual(canonicalize_uri("/api/storage/buckets"), "storage/buckets")
        self.assertEqual(
            canonicalize_uri("/api/storage/buckets?page=2&per_page=10"),
            "storage/buckets?page=2&per_page=10",
        )
        self.assertEqual(canonicalize_uri("///storage/objects/123"), "storage/objects/123")

    def test_generates_valid_hmac_signature(self) -> None:
        nonce = generate_nonce()
        self.assertEqual(len(nonce), 32)
        sig = generate_hmac_signature("POST", "/api/storage/buckets?x=1", 1700000000, "secret_123", nonce)
        expected = hmac.new(
            b"secret_123",
            f"POST\nstorage/buckets?x=1\n1700000000\n{nonce}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        self.assertTrue(hmac.compare_digest(sig, expected))

    def test_config_enforces_https_on_remote_hosts(self) -> None:
        with self.assertRaises(StoreDocError):
            StoreDocConfig(api_url="http://example.com/api", access_key_id="ak", secret_key="sk")

        with StoreDocClient(
            StoreDocConfig(api_url="http://127.0.0.1:8000/api", access_key_id="STD_AK", secret_key="STD_SK")
        ) as client:
            self.assertIsNotNone(client.buckets)

    def test_verifies_webhook_signature_in_constant_time(self) -> None:
        payload = b'{"event":"object.uploaded","id":"123"}'
        secret = "whsec_test"
        sig = "sha256=" + hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
        self.assertTrue(verify_webhook_signature(payload, sig, secret))
        self.assertFalse(verify_webhook_signature(payload, "sha256=" + ("0" * 64), secret))

    def test_validation_guards(self) -> None:
        with self.assertRaises(StoreDocValidationError):
            normalize_object_path("../etc/passwd")
        self.assertEqual(normalize_object_path("/folder\\file.png"), "folder/file.png")
        with self.assertRaises(StoreDocValidationError):
            assert_uuid("not-a-uuid", "bucket_id")
        assert_uuid("550e8400-e29b-41d4-a716-446655440000", "bucket_id")


if __name__ == "__main__":
    unittest.main()
