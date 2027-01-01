"""Day 2 | Exercise the CLI against real SQLite files and controlled responses."""

from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from wafscope import cli, runner
from wafscope.database import connect
from wafscope.importers.har import import_har
from wafscope.models import Configuration


class Day2Flow(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.db = self.root / "history.sqlite"
        self.har = self.root / "shop.har"
        self.request = {"method": "GET", "url": "https://shop.invalid/cart?csrf_token=PRIVATE"}
        self.write_har()
        self.enterContext(patch.object(runner, "ready", return_value=Configuration(1, 5, "mod", "crs", "a"*64)))
        self.send = self.enterContext(patch.object(runner, "measure", return_value=runner.Observation(
            "allowed", 200, 200, 1.0, "ref", ())))

    def write_har(self):
        self.har.write_text(json.dumps({"log": {"entries": [{"request": self.request}]}}))

    def call(self, *args, expected=0):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main([*args, "--db", str(self.db)])
        self.assertEqual(code, expected, err.getvalue())
        return json.loads(out.getvalue() or "null")

    def register(self):
        return str(self.call("datasets", "import", "--har", str(self.har), "--confirm",
                             "--label", "benign")["dataset_id"])

    @unittest.skipUnless(os.name == "posix", "Linux Compose writer lock")
    def test_registered_replay_and_persisted_overhead(self):
        did = self.register()
        with patch.object(runner, "measure_overhead", return_value={
            "warmup": 5, "repetitions": 1, "valid_pairs": 1, "excluded_pairs": 0,
            "median_paired_overhead_ms": -0.2,
        }):
            run = self.call("run", "--dataset", did, "--latency", "--level", "1")
        self.assertEqual(run["tn"], 1)
        self.assertEqual(self.send.call_args.args[0].path, "/cart")
        saved = self.call("export", "--run", str(run["run_id"]), "--format", "json")
        self.assertEqual(saved["paired_latency"]["median_paired_overhead_ms"], -0.2)
        self.assertNotIn(b"PRIVATE", self.db.read_bytes())

    def test_redaction_before_persistence(self):
        self.register()
        db = connect(self.db)
        self.addCleanup(db.close)
        self.assertNotIn("PRIVATE", "\n".join(db.iterdump()))

    def test_missing_body_is_not_silently_reconstructed(self):
        self.request.update(method="POST", bodySize=120)
        self.write_har()
        self.assertEqual(import_har(self.har).accepted, 0)

    def test_log_reconstruction_requires_explicit_opt_in(self):
        path = self.root / "site.log"
        path.write_text('localhost - - [01/Jan/2027:10:00:00 +0000] "GET /cart HTTP/1.1" 200 5 "-" "-"\n')
        args = ("datasets", "import", "--log", str(path), "--confirm", "--label", "benign")
        self.call(*args, expected=2)
        result = self.call(*args, "--reconstruct-get")
        self.assertEqual(result["preview"]["partial"], 1)
        path.write_text('localhost - - [01/Jan/2027:10:00:00 +0000] "POST /cart HTTP/1.1" 200 5 "-" "-"\n')
        self.call(*args, "--reconstruct-get", "--name", "other", expected=2)

    @unittest.skipUnless(os.name == "posix", "Linux Compose writer lock")
    def test_busy_writer_does_not_recover_another_run(self):
        did = self.register()
        with runner.writer(self.db):
            self.call("run", "--dataset", did, expected=2)
        self.send.assert_not_called()

    @unittest.skipUnless(os.name == "posix", "Linux Compose writer lock")
    def test_unknown_dataset_never_sends(self):
        self.call("run", "--dataset", "999", expected=2)
        self.send.assert_not_called()

    def test_security_label_needs_provenance_and_explicit_class(self):
        args = ("datasets", "import", "--har", str(self.har), "--confirm", "--label", "security")
        self.call(*args, expected=2)
        self.call(*args, "--category", "sqli", expected=2)

    def test_doctor_accepts_writable_new_database(self):
        result = self.call("doctor", "--offline")
        self.assertEqual(result["checks"]["database"]["status"], "ok")
        self.assertTrue(self.db.exists())

    @unittest.skipUnless(os.name == "posix", "Linux Compose writer lock")
    def test_all_pairs_excluded_is_incomplete(self):
        did = self.register()
        with patch.object(runner, "measure_overhead", return_value={
            "warmup": 5, "repetitions": 20, "valid_pairs": 0, "excluded_pairs": 20,
            "median_paired_overhead_ms": None,
        }):
            run = self.call("run", "--dataset", did, "--latency", "--level", "1", expected=2)
        self.assertEqual(run["status"], "incomplete")
        self.assertIsNone(run["paired_latency"]["median_paired_overhead_ms"])

    @unittest.skipUnless(os.name == "posix", "Linux Compose writer lock")
    def test_recover_then_refuse_regression_gate_on_incomplete_history(self):
        did = self.register()
        completed = self.call("run", "--dataset", did, "--level", "1")
        db = connect(self.db)
        self.addCleanup(db.close)
        with db:
            abandoned = db.execute(
                """INSERT INTO runs(dataset_id,config_id,status,effective_settings)
                   SELECT dataset_id,config_id,'running',effective_settings FROM runs
                   WHERE run_id=?""", (completed["run_id"],)
            ).lastrowid
        next_run = self.call("run", "--dataset", did, "--level", "1")
        comparison = self.call("compare", "--base", str(abandoned), "--candidate",
                               str(next_run["run_id"]), "--fail-on-regression", expected=2)
        self.assertEqual(comparison["validity"]["mode"], "descriptive")
        self.assertEqual(comparison["base"]["status"], "incomplete")
