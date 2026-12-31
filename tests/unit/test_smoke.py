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
            row = json.dumps({"transaction": event(200)})
            path.write_text(row)
            self.assertIsNone(lookup(path, "test", 0))
            path.write_text((row + "\n") * 2)
            with self.assertRaises(ValueError):
                lookup(path, "test", 0)
            self.assertIsNone(lookup(path, "wrong", 0))
            self.assertEqual(lookup(path, "test", len(row) + 1), event(200))
