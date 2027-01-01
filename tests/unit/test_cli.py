"""WAFScope | CLI tests | Verify commands, exit codes and safe exports."""

from contextlib import redirect_stderr, redirect_stdout
import csv
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from tests.unit.test_compare import _make_dataset, _make_run
from tests.unit.test_datasets import sample
from wafscope.cli import main, sanitize_csv_cell
from wafscope.database import connect, save_config
from wafscope.models import Configuration


class CliTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db_path = self.root / "history.sqlite"
        self.db = connect(self.db_path)
        self.addCleanup(self.db.close)

    def _run_cli(self, *argv):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_sanitize_csv_cell_neutralizes_formula_injection(self):
        for dangerous in ("=SUM(A1)", "+1+1", "-2+3", "@cmd", "\t=1", "\r=1"):
            self.assertTrue(sanitize_csv_cell(dangerous).startswith("'"))
        self.assertEqual(sanitize_csv_cell("normal text"), "normal text")
        self.assertEqual(sanitize_csv_cell(42), "42")
        self.assertEqual(sanitize_csv_cell(None), "")

    def test_doctor_reports_runtime_db_and_dataset_health(self):
        code, out, _ = self._run_cli("doctor", "--db", str(self.db_path), "--offline")
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["checks"]["python"]["status"], "ok")
        self.assertEqual(payload["checks"]["database"]["status"], "ok")
        self.assertEqual(payload["checks"]["dataset"]["status"], "ok")
        self.assertEqual(payload["checks"]["database"]["schema_version"], 2)

    def test_datasets_list_validate_and_import_dry_run(self):
        did, _ = _make_dataset(self.db, [sample(id="B1", split="tuning")], name="shop", version="1.0.0")
        code, out, _ = self._run_cli("datasets", "list", "--db", str(self.db_path))
        self.assertEqual(code, 0)
        items = json.loads(out)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["dataset_id"], did)

        code, out, _ = self._run_cli(
            "datasets",
            "validate",
            str(Path(__file__).resolve().parents[2] / "datasets" / "default.jsonl"),
            "--manifest",
            str(Path(__file__).resolve().parents[2] / "datasets" / "manifest.json"),
        )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["record_count"], 400)

        har_file = self.root / "sample.har"
        har_file.write_text(
            json.dumps(
                {
                    "log": {
                        "version": "1.2",
                        "entries": [
                            {
                                "request": {
                                    "method": "GET",
                                    "url": "https://shop.example.com/catalog?api_key=SECRET",
                                    "headers": [{"name": "Authorization", "value": "Bearer XYZ"}],
                                }
                            }
                        ],
                    }
                }
            ),
            encoding="utf-8",
        )
        code, out, _ = self._run_cli("datasets", "import", "--har", str(har_file), "--dry-run")
        self.assertEqual(code, 0)
        preview = json.loads(out)
        self.assertEqual(preview["accepted"], 1)
        self.assertEqual(preview["sanitized"], 1)
        self.assertEqual(preview["unlabelled"], 1)
        self.assertNotIn("SECRET", out)
        self.assertNotIn("XYZ", out)

        log_file = self.root / "access.log"
        log_file.write_text(
            '10.0.0.1 - - [01/Jan/2027:10:00:00 +0000] "GET /catalog HTTP/1.1" 200 10 "-" "curl/8.0"\n',
            encoding="utf-8",
        )
        code, out, _ = self._run_cli("datasets", "import", "--log", str(log_file), "--dry-run")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["partial"], 1)

    def test_history_report_compare_and_exports(self):
        did, _ = _make_dataset(
            self.db,
            [sample(id="B1", path="/checkout", operation="checkout", category="checkout", split="tuning")],
        )
        cid1 = save_config(self.db, Configuration(1, 5, "3.0.14", "3.3.7", "a" * 64))
        cid3 = save_config(self.db, Configuration(3, 5, "3.0.14", "3.3.7", "b" * 64), prior_id=cid1)
        r1 = _make_run(
            self.db,
            did,
            cid1,
            [("B1", "benign", "checkout", "checkout", "synthetic-shop", "allowed", (), 2.0)],
        )
        r2 = _make_run(
            self.db,
            did,
            cid3,
            [("B1", "benign", "checkout", "checkout", "synthetic-shop", "blocked", ("920273", "949110"), 3.0)],
        )

        code, out, _ = self._run_cli("history", "--db", str(self.db_path))
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)), 2)

        code, out, _ = self._run_cli("report", "--run", str(r2), "--db", str(self.db_path))
        self.assertEqual(code, 0)
        rep = json.loads(out)
        self.assertEqual(rep["run_id"], r2)
        self.assertEqual(rep["fp"], 1)

        code, out, _ = self._run_cli(
            "compare", "--base", str(r1), "--candidate", str(r2), "--db", str(self.db_path)
        )
        self.assertEqual(code, 0)
        diff = json.loads(out)
        self.assertEqual(len(diff["cases"]["new_false_positives"]), 1)

        code, _, _ = self._run_cli(
            "compare",
            "--base",
            str(r1),
            "--candidate",
            str(r2),
            "--db",
            str(self.db_path),
            "--fail-on-regression",
        )
        self.assertEqual(code, 1)

        json_out = self.root / "report.json"
        code, _, _ = self._run_cli(
            "export", "--run", str(r2), "--format", "json", "--db", str(self.db_path), "--output", str(json_out)
        )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(json_out.read_text(encoding="utf-8"))["run_id"], r2)

        csv_out = self.root / "report.csv"
        code, _, _ = self._run_cli(
            "export", "--run", str(r2), "--format", "csv", "--db", str(self.db_path), "--output", str(csv_out)
        )
        self.assertEqual(code, 0)
        rows = list(csv.DictReader(csv_out.read_text(encoding="utf-8").splitlines()))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["case_id"], "B1")
        self.assertEqual(rows[0]["outcome"], "blocked")

    def test_invalid_run_id_returns_exit_code_2(self):
        code, _, err = self._run_cli("report", "--run", "999", "--db", str(self.db_path))
        self.assertEqual(code, 2)
        self.assertTrue(err)

    def test_run_command_rejects_external_target(self):
        with self.assertRaises(SystemExit) as ctx:
            self._run_cli("run", "--dataset", "default", "--target", "https://example.com")
        self.assertEqual(ctx.exception.code, 2)
