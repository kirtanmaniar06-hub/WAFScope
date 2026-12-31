"""WAFScope | Audit tests | Check firewall decisions and incomplete or duplicate records."""

import json
from pathlib import Path
import tempfile
import unittest
from tests.smoke.smoke import classify, lookup


def event(status, *ids):
    return {
        "request": {"headers": {"X-Lab-Id": "test"}},
        "response": {"http_code": status},
        "messages": [{"details": {"ruleId": i}} for i in ids],
    }


class Decisions(unittest.TestCase):
    def test_missing(self):
        self.assertEqual(classify(403, False, None)[0], "invalid")

    def test_status_conflict(self):
        self.assertEqual(classify(200, True, event(403))[0], "invalid")

    def test_application_refusal(self):
        self.assertEqual(classify(403, True, event(403))[0], "shop-denied")

    def test_ambiguous(self):
        self.assertEqual(classify(403, False, event(403, "911100"))[0], "invalid")

    def test_rule_match_only(self):
        self.assertEqual(classify(200, True, event(200, "920350"))[0], "allowed")

    def test_block(self):
        self.assertEqual(
            classify(403, False, event(403, "949110", "911100", "911100")),
            ("blocked", ["911100", "949110"]),
        )

    def test_partial_and_duplicate(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "log"
            row = json.dumps({"transaction": event(200)}).encode("utf-8")
            path.write_bytes(row)
            self.assertIsNone(lookup(path, "test", 0))
            for ending in (b"\n", b"\r\n"):
                with self.subTest(ending=ending):
                    record = row + ending
                    path.write_bytes(record * 2)
                    with self.assertRaisesRegex(ValueError, "duplicate audit marker"):
                        lookup(path, "test", 0)
                    self.assertIsNone(lookup(path, "wrong", 0))
                    self.assertEqual(lookup(path, "test", len(record)), event(200))

    def test_offset_between_cr_and_lf(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "log"
            row = json.dumps({"transaction": event(200)}).encode("utf-8")
            # A snapshot may catch CR before the writer appends LF.
            path.write_bytes(row + b"\r")
            offset = path.stat().st_size
            self.assertIsNone(lookup(path, "test", offset))
            with path.open("ab") as stream:
                stream.write(b"\n" + row + b"\r\n")
            self.assertEqual(lookup(path, "test", offset), event(200))
