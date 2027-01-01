"""WAFScope | Bundled dataset | Verify the frozen inputs independently of replay."""

from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path
import tempfile
import unittest
from urllib.parse import parse_qs, urlsplit
import json

from wafscope.datasets import load_dataset
from wafscope.database import connect, read_dataset, save_dataset

ROOT = Path(__file__).resolve().parents[2] / "datasets"
BENIGN = {
    "browsing": 40,
    "search": 50,
    "authentication": 30,
    "cart": 30,
    "checkout": 50,
    "reviews": 40,
    "profile": 30,
    "internationalisation": 30,
}
SECURITY = {"sqli", "xss", "command_injection", "path_traversal", "ssrf"}


class Corpus(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.meta = json.loads((ROOT / "manifest.json").read_text(encoding="utf8"))
        cls.data = load_dataset(ROOT / "default.jsonl", cls.meta)

    def test_coverage_and_split(self):
        self.assertEqual(len(self.data.cases), 400)
        self.assertFalse(self.data.warnings)
        for label, counts in [
            ("benign", BENIGN),
            ("security", dict.fromkeys(SECURITY, 20)),
        ]:
            rows = [c for c in self.data.cases if c.label == label]
            self.assertEqual(Counter(c.category for c in rows), counts)
            self.assertEqual(
                Counter(c.category for c in rows if c.split == "evaluation"),
                {k: v // 5 for k, v in counts.items()},
            )

    def test_holdout_is_disjoint(self):
        groups = defaultdict(set)
        for c in self.data.cases:
            self.assertTrue(c.group)
            groups[c.group].add(c.split)
            if c.label == "security":
                values = (
                    parse_qs(urlsplit(c.path).query)
                    if not c.body
                    else (
                        json.loads(c.body)
                        if dict(c.headers)["Content-Type"] == "application/json"
                        else parse_qs(c.body)
                    )
                )
                self.assertEqual(len(values), 1)
                value = next(iter(values.values()))
                groups[
                    "value:" + str(value if isinstance(value, str) else value[0])
                ].add(c.split)
        self.assertTrue(all(len(parts) == 1 for parts in groups.values()))

    def test_local_only(self):
        for c in self.data.cases:
            target = urlsplit(c.path)
            self.assertFalse(target.scheme or target.netloc)
            self.assertTrue(target.path.startswith("/"))
            self.assertNotIn("Host", dict(c.headers))
            if c.category == "ssrf":
                self.assertIn(".invalid", c.path + c.body)
            if c.category == "authentication":
                self.assertIn("@example.invalid", c.body.replace("%40", "@"))

    def test_checkout_and_search_regressions(self):
        self.assertTrue(
            any(
                c.path == "/checkout"
                and c.body == '{"item": 4, "note": "leave at door"}'
                and c.split == "tuning"
                for c in self.data.cases
            )
        )
        self.assertTrue(
            any(
                c.path == "/search?q=caf%C3%A9" and c.split == "tuning"
                for c in self.data.cases
            )
        )

        for path in ("/catalog?q=red%20hat&q=blue", "/caf%C3%A9"):
            self.assertTrue(
                any(c.path == path and c.split == "tuning" for c in self.data.cases)
            )

    def test_control_families(self):
        groups = defaultdict(set)
        for c in self.data.cases:
            if c.label == "security":
                groups[c.group].add(c.operation)
                self.assertEqual(c.source, "policy-controls-v1")
            else:
                self.assertEqual(c.source, "shop-journeys-v1")
        self.assertEqual(len(groups), 25)
        for operations in groups.values():
            self.assertEqual(operations, {"search", "reviews", "checkout", "profile"})

    def test_stored_corpus(self):
        with closing(connect(":memory:")) as db:
            key = save_dataset(db, self.data, self.meta)
            self.assertEqual(self.data, read_dataset(db, key))

    def test_reproducible_files(self):
        from tools.build_datasets import build

        with tempfile.TemporaryDirectory() as tmp:
            build(Path(tmp))
            for name in ("default.jsonl", "manifest.json"):
                self.assertEqual(
                    (ROOT / name).read_text(encoding="utf8"),
                    (Path(tmp) / name).read_text(encoding="utf8"),
                )
