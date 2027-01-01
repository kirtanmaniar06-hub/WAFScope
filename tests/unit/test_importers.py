"""WAFScope | Importer tests | Verify sanitization, previews and registration."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from wafscope.database import connect, read_dataset, save_dataset
from wafscope.importers import register_import
from wafscope.importers.access_log import import_access_log
from wafscope.importers.har import import_har
from wafscope.sanitizer import sanitize_headers, sanitize_json, sanitize_target


def _har_payload(entries):
    return json.dumps({"log": {"version": "1.2", "entries": entries}})


class SanitizerTests(TestCase):
    def test_sanitize_headers_drops_secrets_and_keeps_allowlist(self):
        headers, redacted = sanitize_headers(
            [
                {"name": "Authorization", "value": "Bearer super-secret-jwt"},
                {"name": "Cookie", "value": "session=abc123"},
                {"name": "X-API-Key", "value": "key-999"},
                {"name": "Host", "value": "shop.example.org"},
                {"name": "Content-Type", "value": "application/json; charset=utf-8"},
                {"name": "Accept", "value": "application/json"},
                {"name": "Accept-Language", "value": "en-US"},
            ]
        )
        self.assertEqual(
            headers,
            {
                "Accept": "application/json",
                "Accept-Language": "en-US",
                "Content-Type": "application/json",
            },
        )
        self.assertIn("authorization", redacted)
        self.assertIn("cookie", redacted)
        self.assertIn("x-api-key", redacted)
        self.assertNotIn("super-secret-jwt", json.dumps(headers))
        self.assertNotIn("abc123", json.dumps(headers))

    def test_sanitize_target_strips_host_fragment_secrets_and_redirects(self):
        path, redacted = sanitize_target(
            "https://prod.example.com:8443/search?q=café&api_key=SECRET1&redirect=https://evil.example/#frag"
        )
        self.assertTrue(path.startswith("/search?"))
        self.assertNotIn("prod.example.com", path)
        self.assertNotIn("SECRET1", path)
        self.assertNotIn("evil.example", path)
        self.assertNotIn("#frag", path)
        self.assertIn("caf%C3%A9", path)
        self.assertIn("api_key", redacted)
        self.assertIn("redirect", redacted)

    def test_sanitize_nested_json_removes_sensitive_fields(self):
        raw = json.dumps(
            {
                "item": "jacket",
                "customer": {
                    "name": "Alice",
                    "password": "my-password-123",
                    "nested": [{"token": "tok-456", "qty": 2}],
                },
                "next": "https://other.example/cb",
            }
        )
        cleaned, redacted = sanitize_json(raw)
        self.assertNotIn("my-password-123", cleaned)
        self.assertNotIn("tok-456", cleaned)
        self.assertNotIn("other.example", cleaned)
        data = json.loads(cleaned)
        self.assertEqual(data["item"], "jacket")
        self.assertEqual(data["customer"]["nested"][0]["qty"], 2)
        self.assertIn("password", redacted)
        self.assertIn("token", redacted)
        self.assertIn("next", redacted)


class HarImporterTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def _write(self, name, content):
        path = self.root / name
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        return path

    def test_valid_har_sanitizes_deduplicates_and_stays_unlabelled(self):
        entry = {
            "request": {
                "method": "POST",
                "url": "https://shop.example.com/checkout?token=TOPSECRET",
                "headers": [
                    {"name": "Authorization", "value": "Bearer SECRETJWT"},
                    {"name": "Content-Type", "value": "application/json"},
                ],
                "postData": {
                    "mimeType": "application/json",
                    "text": json.dumps(
                        {"item": "mug", "user": {"password": "PWSECRET"}}
                    ),
                },
            }
        }
        har_path = self._write("traffic.har", _har_payload([entry, entry]))
        preview = import_har(har_path)
        self.assertEqual(preview.total_input, 2)
        self.assertEqual(preview.accepted, 1)
        self.assertEqual(preview.duplicates, 1)
        self.assertEqual(preview.sanitized, 1)
        self.assertEqual(preview.unlabelled, 1)
        self.assertEqual(preview.partial, 0)
        rec = preview.records[0]
        self.assertIsNone(rec.label)
        self.assertIsNone(rec.expected)
        self.assertEqual(rec.completeness, "complete")
        self.assertTrue(rec.path.startswith("/checkout"))
        serialized = json.dumps(preview.summary()) + rec.path + rec.body
        for secret in ("TOPSECRET", "SECRETJWT", "PWSECRET", "shop.example.com"):
            self.assertNotIn(secret, serialized)

    def test_malformed_empty_unsupported_and_oversized_har(self):
        for name, data in [
            ("bad.har", "{not-json"),
            ("empty_obj.har", "{}"),
            ("empty_entries.har", _har_payload([])),
        ]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                import_har(self._write(name, data))

        entries = [
            {
                "request": {
                    "method": "CONNECT",
                    "url": "https://example.com/tunnel",
                    "headers": [],
                }
            },
            {
                "request": {
                    "method": "POST",
                    "url": "https://example.com/upload",
                    "headers": [{"name": "Content-Type", "value": "image/png"}],
                    "postData": {"mimeType": "image/png", "text": "binary"},
                }
            },
            {
                "request": {
                    "method": "POST",
                    "url": "https://example.com/big",
                    "headers": [{"name": "Content-Type", "value": "application/json"}],
                    "postData": {
                        "mimeType": "application/json",
                        "text": json.dumps({"pad": "x" * (1024 * 1024 + 10)}),
                    },
                }
            },
            {
                "request": {
                    "method": "GET",
                    "url": "https://example.com/ok",
                    "headers": [],
                }
            },
        ]
        preview = import_har(self._write("mixed.har", _har_payload(entries)))
        self.assertEqual(preview.total_input, 4)
        self.assertEqual(preview.accepted, 1)
        self.assertEqual(preview.rejected, 3)
        self.assertIn("unsupported_method", preview.rejection_reasons)
        self.assertIn("unsupported_content_type", preview.rejection_reasons)
        self.assertIn("oversized_body", preview.rejection_reasons)

    def test_register_requires_confirmation_and_explicit_label_and_persists_cleanly(self):
        entry = {
            "request": {
                "method": "POST",
                "url": "https://shop.example.com/checkout?api_key=RAWKEY",
                "headers": [{"name": "Content-Type", "value": "application/json"}],
                "postData": {
                    "mimeType": "application/json",
                    "text": json.dumps({"note": "café", "password": "RAWPW"}),
                },
            }
        }
        har_path = self._write("ok.har", _har_payload([entry]))
        preview = import_har(har_path)

        db = connect(":memory:")
        self.addCleanup(db.close)

        with self.assertRaises(ValueError):
            register_import(db, preview, name="imp", version="1", confirmed=False, label="benign")
        with self.assertRaises(ValueError):
            register_import(db, preview, name="imp", version="1", confirmed=True, label=None)

        did, manifest = register_import(
            db, preview, name="imp", version="1", confirmed=True, label="benign", split="tuning"
        )
        ds = read_dataset(db, did)
        self.assertEqual(len(ds.cases), 1)
        self.assertEqual(manifest["name"], "imp")
        raw_dump = json.dumps([c.as_dict() for c in ds.cases])
        self.assertNotIn("RAWKEY", raw_dump)
        self.assertNotIn("RAWPW", raw_dump)
        self.assertNotIn("shop.example.com", raw_dump)

        # Fingerprint is reproducible
        preview2 = import_har(har_path)
        did2, manifest2 = register_import(
            db, preview2, name="imp2", version="1", confirmed=True, label="benign", split="tuning"
        )
        self.assertEqual(manifest["content_hash"], manifest2["content_hash"])
        self.assertNotEqual(did, did2)

        # Never silently overwrites existing dataset version
        with self.assertRaises(Exception):
            register_import(
                db, preview2, name="imp", version="1", confirmed=True, label="benign", split="tuning"
            )


class AccessLogImporterTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def _write(self, name, text):
        path = self.root / name
        path.write_text(text, encoding="utf-8")
        return path

    def test_valid_combined_log_marks_partial_and_sanitizes(self):
        log_text = "\n".join(
            [
                '10.0.0.1 - - [01/Jan/2027:10:00:00 +0000] "GET /catalog?q=boots&session_id=SECRET HTTP/1.1" 200 123 "-" "Mozilla/5.0"',
                '10.0.0.2 - - [01/Jan/2027:10:00:01 +0000] "POST /checkout HTTP/1.1" 200 45 "https://shop.local/cart" "Mozilla/5.0"',
                '10.0.0.1 - - [01/Jan/2027:10:00:02 +0000] "GET /catalog?q=boots&session_id=SECRET HTTP/1.1" 200 123 "-" "Mozilla/5.0"',
                "not a valid log line",
            ]
        )
        preview = import_access_log(self._write("access.log", log_text))
        self.assertEqual(preview.total_input, 4)
        self.assertEqual(preview.accepted, 2)
        self.assertEqual(preview.duplicates, 1)
        self.assertEqual(preview.rejected, 1)
        self.assertEqual(preview.sanitized, 1)
        self.assertEqual(preview.unlabelled, 2)
        self.assertEqual(preview.partial, 2)
        self.assertIn("malformed_log_line", preview.rejection_reasons)
        for rec in preview.records:
            self.assertEqual(rec.body, "")
            self.assertEqual(rec.headers, {})
            self.assertEqual(rec.completeness, "partial")
            self.assertIsNone(rec.label)
            self.assertNotIn("SECRET", rec.path)

    def test_empty_log_fails(self):
        with self.assertRaises(ValueError):
            import_access_log(self._write("empty.log", "\n\n"))
