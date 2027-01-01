"""WAFScope | Runner | Exercise run lifecycle without a Docker host."""

import unittest
from unittest.mock import patch
from wafscope import runner
from wafscope.database import connect
from wafscope.models import Configuration
from wafscope.datasets import freeze
from tests.unit.test_datasets import sample


class Runner(unittest.TestCase):
    def setUp(self):
        self.db = connect(":memory:")
        self.addCleanup(self.db.close)
        data = freeze(
            [
                sample(id="A", split="tuning"),
                sample(id="B", path="/cart", split="tuning"),
                sample(id="C", path="/other"),
            ]
        )
        self.enterContext(
            patch.object(
                runner,
                "bundled",
                return_value=(data, data.manifest("shop", "1", "test", "NOASSERTION")),
            )
        )
        self.ready = self.enterContext(
            patch.object(
                runner,
                "ready",
                return_value=Configuration(1, 5, "mod", "crs", "f" * 64),
            )
        )
        self.exchange = self.enterContext(
            patch.object(
                runner,
                "measure",
                return_value=runner.Observation("allowed", 200, 200, 2.0, "tx", ()),
            )
        )

    def test_repeat_run(self):
        a = runner.evaluate(self.db, 1)
        b = runner.evaluate(self.db, 1)
        self.assertNotEqual(a["run_id"], b["run_id"])
        self.assertEqual(a["tn"], 2)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM datasets").fetchone()[0], 1
        )
        self.assertEqual(
            self.db.execute("SELECT count(DISTINCT marker) FROM results").fetchone()[0],
            4,
        )

    def test_partial_error(self):
        self.exchange.side_effect = [
            TimeoutError(),
            runner.Observation("blocked", 403, None, 2, "tx", ("920272", "949110")),
        ]
        result = runner.evaluate(self.db, 1)
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(result["evidence_completeness"], 0.5)
        self.assertEqual(result["top_fp_rules"], {"920272": 1})
        self.assertEqual(
            self.db.execute("SELECT invalid FROM run_metrics").fetchone()[0], 1
        )

    def test_level_failure(self):
        self.ready.side_effect = ValueError("wrong level")
        with self.assertRaises(ValueError):
            runner.evaluate(self.db, 1)
        self.exchange.assert_not_called()

    def test_interrupted(self):
        self.exchange.side_effect = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            runner.evaluate(self.db, 1)
        self.assertEqual(
            self.db.execute("SELECT status FROM runs").fetchone()[0], "cancelled"
        )

    def test_configuration_change(self):
        self.ready.side_effect = [
            self.ready.return_value,
            Configuration(3, 5, "mod", "crs", "d" * 64),
        ]
        with self.assertRaises(ValueError):
            runner.evaluate(self.db, 1)
        self.assertEqual(
            self.db.execute("SELECT status FROM runs").fetchone()[0], "failed"
        )

    def test_recovery_only_closes_abandoned_run(self):
        first = runner.evaluate(self.db, 1)
        with self.db:
            old = self.db.execute(
                """INSERT INTO runs (dataset_id,config_id,effective_settings,status)
                SELECT dataset_id,config_id,effective_settings,'running' FROM runs"""
            ).lastrowid
        runner.recover(self.db)
        self.assertEqual(runner.report(self.db, old)["status"], "incomplete")
        self.assertEqual(runner.report(self.db, first["run_id"]), first)

    def test_evaluation_is_opt_in(self):
        result = runner.evaluate(self.db, 1, "evaluation")
        self.assertEqual(result["attempted"], 1)
        self.assertEqual(self.exchange.call_args.args[0].id, "C")
        self.assertIsNone(result["precision"])

    def test_abort_after_lost_evidence(self):
        data = freeze(
            sample(id=f"A{n}", path=f"/item/{n}", split="tuning") for n in range(6)
        )
        self.exchange.side_effect = TimeoutError()
        with patch.object(
            runner,
            "bundled",
            return_value=(data, data.manifest("batch", "1", "test", "NOASSERTION")),
        ):
            r = runner.evaluate(self.db, 1)
        self.assertEqual(
            (r["status"], r["invalid"], r["attempted"], r["planned"]),
            ("incomplete", 3, 3, 6),
        )


class Readiness(unittest.TestCase):
    def test_readiness_requires_matching_level_and_threshold(self):
        probe = runner.Observation("allowed", 200, 200, 1, "tx", ())
        tx = {
            "producer": {
                "modsecurity": "ModSecurity",
                "components": ["OWASP_CRS/3.3.7"],
                "secrules_engine": "Enabled",
            },
            "messages": [
                {"details": {"ruleId": "10002"}, "message": "Active PL 1"},
                {"details": {"ruleId": "10003"}, "message": "Inbound threshold 5"},
            ],
        }
        with patch.object(runner, "_exchange", return_value=(probe, tx, "a" * 64)):
            self.assertEqual(runner.ready(1).threshold, 5)
            with self.assertRaises(ValueError):
                runner.ready(2)
            tx["messages"].pop()
            with self.assertRaises(ValueError):
                runner.ready(1)

    def test_bundled_digest_is_pinned(self):
        with patch.object(runner, "CONTENT_HASH", "0" * 64), self.assertRaises(
            ValueError
        ):
            runner.bundled()


class AuditEncoding(unittest.TestCase):
    def test_truncated_excerpt_only(self):
        from wafscope.audit import decode_record

        raw = b'{"transaction":{"messages":[{"details":{"data":"Tokyo: \xe6\x9d\xb1\xe4 sample","ruleId":"942460"}}]}}'
        details = decode_record(raw)["transaction"]["messages"][0]["details"]
        self.assertEqual(details["ruleId"], "942460")
        self.assertNotIn("data", details)

    def test_invalid_audit_fields_fail(self):
        from wafscope.audit import decode_record

        for line in [
            b'{"transaction":{"request":{"headers":{"X-Lab-ID":"\xe4"}}}}',
            b'{"transaction":{"messages":[{"details":{"ruleId":"\xe4"}}]}}',
            b'{"transaction":{"data":"\xe4"}}',
            b'{"transaction":',
        ]:
            with self.assertRaises(ValueError):
                decode_record(line)
