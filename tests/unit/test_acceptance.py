"""Day 2 acceptance regressions. IDs refer to docs/acceptance.md."""

from contextlib import closing, redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from tests import performance
from tests.unit.test_compare import _make_dataset, _make_run
from tests.unit.test_datasets import sample
from tests.unit.test_metrics import row
from wafscope import cli, database, latency, runner
from wafscope.compare import compare_runs
from wafscope.importers.access_log import import_access_log
from wafscope.importers.har import import_har
from wafscope.metrics import summarize
from wafscope.models import Configuration
from wafscope.sanitizer import sanitize_json, sanitize_target
from wafscope.validator import validate_case


class Imports(TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "sample"

    def preview(self, **changes):
        request = {"url": "https://shop.invalid/cart", "method": "GET", **changes}
        entry = {"request": request, "response": {"status": 201, "content": "PRIVATE"}}
        self.path.write_text(json.dumps({"log": {"entries": [entry]}}))
        return import_har(self.path)

    def test_imp009_san012_duplicate_headers(self):
        headers = [{"name": "Accept", "value": "a"}, {"name": "accept", "value": "b"}]
        self.assertEqual(self.preview(headers=headers).rejected, 1)

    def test_imp011_only_response_status(self):
        result = self.preview().records[0]
        self.assertEqual(result.original_status, 201)
        self.assertIsNone(result.label)
        self.assertNotIn("PRIVATE", repr(result))

    def test_imp012_san013_014_invalid_urls(self):
        for url in ("not a URL", "https://bad host/", "//shop.invalid/a",
                    "/a?x=%GG", "/%4", "https://shop.invalid:bad/a", "/a\n"):
            with self.subTest(url=url):
                self.assertEqual(self.preview(url=url).rejected, 1)

    def test_imp017_timestamp(self):
        for date in ("date", "30/Feb/2027:10:00:00 +0000", "01/Jan/2027:27:00:00 +0000"):
            with self.subTest(date=date):
                self.path.write_text(f'localhost - - [{date}] "GET / HTTP/1.1" 200 1 "-" "-"')
                self.assertEqual(import_access_log(self.path).rejected, 1)

    def test_san010_011_encoded_names(self):
        for key in ("%2570assword", "%252570assword", "%2525252570assword"):
            with self.subTest(key=key):
                result = self.preview(url=f"/?{key}=PRIVATE")
                self.assertNotIn("PRIVATE", repr(result))
        self.assertEqual(sanitize_target("/?q=50%25")[0], "/?q=50%25")

    def test_san019_depth(self):
        with self.assertRaises(ValueError):
            sanitize_json("[" * 500 + "1" + "]" * 500)


class History(TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.path = self.root / "history.sqlite"
        self.db = self.enterContext(closing(database.connect(self.path)))
        self.did, _ = _make_dataset(self.db, [sample()])
        self.cid = database.save_config(self.db, Configuration(1, 5, "m", "c", "f" * 64))

    def test_db012_run_cannot_return_to_queue(self):
        with self.db:
            self.db.execute("INSERT INTO runs(dataset_id,config_id,status) VALUES(?,?,'running')",
                            (self.did, self.cid))
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE runs SET status='pending'")

    def test_cmp018_invalid_snapshot(self):
        with self.db:
            rid = self.db.execute(
                "INSERT INTO runs(dataset_id,config_id,status,effective_settings) "
                "VALUES(?,?,'completed','[]')", (self.did, self.cid)
            ).lastrowid
        with self.assertRaises(ValueError):
            compare_runs(self.db, rid, rid)

    def test_met015_f1(self):
        cases = [row(label, outcome) for label in ("benign", "security")
                 for outcome in ("blocked", "allowed")]
        self.assertEqual(summarize(cases)["f1"], .5)
        self.assertEqual(summarize([row("security", "allowed")])["f1"], 0)
        self.assertIsNone(summarize([row("benign", "blocked")])["f1"])

    def test_cli019_020_formula_prefix(self):
        for prefix in ("  ", "\t", "\r", "\n", "\x00", "\u2003"):
            with self.subTest(prefix=prefix):
                self.assertTrue(cli.sanitize_csv_cell(prefix + "=1").startswith("'"))

    def test_cli024_preserve_prior_file(self):
        rid = _make_run(self.db, self.did, self.cid, [
            ("BEN-001", "benign", "checkout", "checkout", "synthetic-shop", "allowed", (), 1)
        ])
        dest = self.root / "report"
        for fmt in ("json", "csv"):
            with self.subTest(fmt=fmt), redirect_stderr(StringIO()):
                dest.write_text("prior")
                with patch("os.replace", side_effect=OSError("disk error")):
                    rc = cli.main(["export", "--db", str(self.path), "--run", str(rid),
                                   "--format", fmt, "--output", str(dest)])
                self.assertEqual(dest.read_text(), "prior")
                self.assertEqual(rc, 2)
                self.assertEqual(set(self.root.iterdir()), {dest, self.path})

    def test_cli025_invalid_environment(self):
        with patch.dict(os.environ, PL="PRIVATE"), redirect_stderr(StringIO()) as err:
            self.assertEqual(cli.main(["run", "--db", str(self.path)]), 2)
        self.assertNotIn("PRIVATE", err.getvalue())


class Timing(TestCase):
    def setUp(self):
        self.case = validate_case(sample())
        self.headers = {"X-Shop": "reached", "X-Shop-Bytes": str(len(self.case.body.encode())),
                        "X-Shop-Target": sha256(self.case.path.encode()).hexdigest(),
                        "X-Lab-Upstream": "200", "X-Lab-Config": "f" * 64}
        self.response = Mock(status=200)
        self.response.getheader.side_effect = self.headers.get

    def test_run019_baseline_is_never_scored(self):
        self.headers["X-Lab-Mode"] = "baseline"
        tx = {"request": {"method": "POST", "uri": self.case.path}, "messages": [],
              "response": {"http_code": 200, "headers": self.headers}, "unique_id": "ref"}
        with patch.object(runner, "checkpoint", return_value=(0, None)), \
             patch.object(runner, "HTTPConnection") as client, \
             patch.object(runner, "lookup", return_value=tx):
            client.return_value.getresponse.return_value = self.response
            with self.assertRaises(RuntimeError):
                runner._exchange("marker", self.case)

    def test_lat007_missing_protected_identity(self):
        with patch.object(latency, "HTTPConnection") as client:
            client.return_value.getresponse.return_value = self.response
            with self.assertRaises(RuntimeError):
                latency._send_local("protected", self.case)

    def test_lat012_013_014_invalid_raw_duration(self):
        for value in (float("nan"), float("inf"), -1):
            for pair in [(value, 1), (1, value)]:
                with self.subTest(pair=pair), self.assertRaises(ValueError):
                    latency.summarize_pairs([pair], {})

    def test_lat015_sender_error(self):
        result = latency.measure_overhead([self.case], warmup=1, repetitions=2,
                                          sender=Mock(side_effect=TimeoutError()))
        self.assertEqual(result["excluded_reasons"], {"transport_error": 2})
        self.assertIsNone(result["median_paired_overhead_ms"])

    def test_lat019_zero_success(self):
        with patch.object(performance, "wait_ready"), patch.object(sys, "argv", ["perf"]), \
             patch.object(performance, "catalog", side_effect=OSError()), \
             redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()):
            self.assertEqual(performance.main(), 2)
        self.assertNotIn("requests_per_second", out.getvalue())

    def test_lat020_unavailable_statistics(self):
        with patch.object(performance, "wait_ready"), patch.object(performance, "catalog", return_value=1), \
             patch.object(performance, "snapshot", side_effect=OSError()), \
             patch.object(sys, "argv", ["perf", "--pids", "999"]), redirect_stdout(StringIO()) as out:
            self.assertEqual(performance.main(), 0)
        for line in out.getvalue().splitlines():
            self.assertEqual(json.loads(line)["resources"], "unavailable")
