"""WAFScope | Dataset tests | Check request validation and version integrity."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from wafscope.datasets import load_dataset
from wafscope.validator import validate_case


def sample(**changes):
    row = dict(
        id="BEN-001",
        label="benign",
        category="checkout",
        operation="checkout",
        method="POST",
        path="/checkout",
        headers={"Content-Type": "application/json"},
        body='{"note":"café"}',
        expected="allowed",
        source="synthetic-shop",
        split="evaluation",
        completeness="complete",
    )
    return row | changes


class DatasetTests(TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "cases.jsonl"

    def load(self, *rows, manifest=None):
        self.path.write_text(
            "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
        )
        return load_dataset(self.path, manifest)

    def test_canonical_order_and_manifest(self):
        a, b = sample(), sample(id="BEN-002", path="/cart")
        dataset = self.load(a, b)
        self.assertEqual(
            dataset.content_hash,
            self.load(b, dict(reversed(list(a.items())))).content_hash,
        )
        manifest = dataset.manifest("shop", "1", "Synthetic", "CC0-1.0")
        self.assertEqual(manifest["record_count"], 2)
        self.assertEqual(manifest["categories"], {"checkout": 2})
        self.assertEqual(self.load(a, b, manifest=manifest), dataset)
        for key, value in (
            ("record_count", 3),
            ("categories", {}),
            ("schema_version", 2),
            ("license", ""),
        ):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.load(a, b, manifest=manifest | {key: value})
        with self.assertRaisesRegex(ValueError, "content_hash"):
            self.load(a, b | {"path": "/orders"}, manifest=manifest)

    def test_raw_body_and_path_preserved(self):
        row = sample(path="/catalog%2Fitem?q=red%20hat&q=blue")
        case = validate_case(row)
        self.assertEqual(case.as_dict(), row)
        self.assertNotEqual(
            self.load(row).content_hash, self.load(row | {"body": "{}"}).content_hash
        )

    def test_duplicate_ids_and_content(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.load(sample(), sample())
        ds = self.load(sample(), sample(id="BEN-2"))
        self.assertEqual(len(ds.warnings), 1)
        with self.assertRaisesRegex(ValueError, "split"):
            self.load(sample(), sample(id="BEN-2", split="tuning"))

    def test_related_cases_stay_together(self):
        with self.assertRaisesRegex(ValueError, "split"):
            self.load(
                sample(group="cart"),
                sample(id="BEN-2", path="/cart", group="cart", split="tuning"),
            )

    def test_bad_file(self):
        for content in (
            b"",
            b"\n",
            b"null",
            b"{",
            b'{"id":"a","id":"b"}',
            b"\xff",
            b"[]",
            b"NaN",
        ):
            self.path.write_bytes(content)
            with self.subTest(content=content), self.assertRaises(ValueError):
                load_dataset(self.path)

    def test_invalid_records(self):
        for change in (
            dict(id=""),
            dict(method="CONNECT"),
            dict(url="https://example.org"),
            dict(category="unknown"),
            dict(label="security"),
            dict(expected="blocked"),
            dict(split="train"),
            dict(completeness="partial"),
            dict(body={}),
            dict(headers=[]),
            dict(body="bad JSON"),
            dict(body="{}" + " " * (1024 * 1024)),
            dict(source=None),
        ):
            with self.subTest(fields=list(change)), self.assertRaises(ValueError):
                validate_case(sample(**change))
        with self.assertRaises(ValueError):
            validate_case({})

    def test_origin_form(self):
        for path in (
            "https://example.org",
            "//example.org",
            "/\\host",
            "/bad\r\n",
            "/%0D",
            "/a#b",
            "/bad%",
            "/%2Fhost",
            "/a b",
            "/café",
        ):
            with self.subTest(path=path), self.assertRaises(ValueError):
                validate_case(sample(path=path))

    def test_restricted_headers_and_credentials(self):
        for name in (
            "Host",
            "cookie",
            "Authorization",
            "Content-Length",
            "X-Lab-ID",
            "Transfer-Encoding",
        ):
            with self.subTest(name=name), self.assertRaises(ValueError):
                validate_case(sample(headers={name: "test"}))
        for row in (
            sample(path="/?access%5Ftoken=private"),
            sample(body='{"customer":{"password":"private"}}'),
            sample(
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                body="api_key=private",
            ),
        ):
            with self.assertRaises(ValueError) as err:
                self.load(row)
            self.assertNotIn("private", str(err.exception))

    def test_security_category_requires_block(self):
        row = sample(label="security", category="xss", expected="blocked")
        self.assertEqual(validate_case(row).label, "security")

    def test_four_hundred_records_with_holdout(self):
        cases = [
            sample(
                id=f"case-{n}",
                path=f"/product/{n}",
                split="evaluation" if n % 5 == 0 else "tuning",
            )
            for n in range(400)
        ]
        ds = self.load(*cases)
        self.assertEqual(ds.summary()["splits"], {"evaluation": 80, "tuning": 320})
        self.assertFalse(ds.warnings)

    def test_duplicate_warnings_stable_under_reordering(self):
        a, b = sample(), sample(id="BEN-002")
        self.assertEqual(self.load(a, b), self.load(b, a))

    def test_no_untrusted_body_or_query_fields(self):
        for changes in (
            dict(path="/?password=secret"),
            dict(body='{"next":"https://example.org"}'),
            dict(path="/?redirect=https%3A%2F%2Fexample.org"),
            dict(body='{"user":{"session_id":"secret"}}'),
            dict(body='{"token":"a","token":"b"}'),
            dict(path="/?api_key=secret"),
            dict(
                headers={
                    "Content-Type": "application/json",
                    "content-type": "application/json",
                }
            ),
        ):
            with self.subTest(changes=list(changes)), self.assertRaises(ValueError):
                validate_case(sample(**changes))
