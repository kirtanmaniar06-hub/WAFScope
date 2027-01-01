"""WAFScope | Latency tests | Verify paired baseline overhead calculations."""

from unittest import TestCase

from tests.unit.test_datasets import sample
from wafscope.database import connect, save_config, save_dataset
from wafscope.datasets import freeze
from wafscope.latency import (
    ProbeResponse,
    measure_overhead,
    save_latency_run,
    summarize_pairs,
    validate_measurement_cases,
)
from wafscope.models import Configuration


class LatencyTests(TestCase):
    def test_validate_rejects_security_and_control_cases(self):
        benign = freeze([sample(id="B1", split="tuning")]).cases[0]
        security = freeze(
            [sample(id="S1", label="security", category="sqli", expected="blocked", split="tuning")]
        ).cases[0]
        control = freeze(
            [
                sample(
                    id="C1",
                    label="security",
                    category="sqli",
                    expected="blocked",
                    source="policy-controls-v1",
                    split="tuning",
                )
            ]
        ).cases[0]
        self.assertEqual(validate_measurement_cases([benign]), (benign,))
        with self.assertRaises(ValueError):
            validate_measurement_cases([security])
        with self.assertRaises(ValueError):
            validate_measurement_cases([control])
        with self.assertRaises(ValueError):
            validate_measurement_cases([])

    def test_warmup_and_alternating_order_and_negative_differences(self):
        case = freeze([sample(id="B1", split="tuning")]).cases[0]
        calls = []

        def fake_send(target, _case):
            calls.append(target)
            # After 2 warmup pairs (4 calls), produce 4 measured pairs including a negative diff
            seq = [
                1.0, 2.0,  # warmup 1 (baseline, protected)
                2.0, 1.0,  # warmup 2 (protected, baseline)
                1.0, 1.5,  # pair 0: baseline=1.0, protected=1.5 (+0.5)
                2.0, 1.0,  # pair 1: protected=2.0, baseline=1.0 (+1.0)
                2.5, 2.0,  # pair 2: baseline=2.5, protected=2.0 (-0.5 negative noise preserved!)
                3.0, 2.0,  # pair 3: protected=3.0, baseline=2.0 (+1.0)
            ]
            idx = len(calls) - 1
            return ProbeResponse(
                status=200,
                shop_reached=True,
                target_hash="h",
                body_bytes=0,
                elapsed_ms=seq[idx],
            )

        result = measure_overhead(
            [case],
            warmup=2,
            repetitions=4,
            sender=fake_send,
        )
        # First 4 calls are warmup, then alternating (baseline, protected), (protected, baseline)...
        self.assertEqual(
            calls,
            [
                "baseline", "protected",
                "protected", "baseline",
                "baseline", "protected",
                "protected", "baseline",
                "baseline", "protected",
                "protected", "baseline",
            ],
        )
        self.assertEqual(result["valid_pairs"], 4)
        self.assertEqual(result["excluded_pairs"], 0)
        self.assertEqual(result["excluded_reasons"], {})
        # Diffs: [+0.5, +1.0, -0.5, +1.0] -> sorted [-0.5, 0.5, 1.0, 1.0] -> median = 0.75
        self.assertAlmostEqual(result["median_paired_overhead_ms"], 0.75)
        self.assertEqual(result["min_paired_overhead_ms"], -0.5)
        self.assertAlmostEqual(result["baseline_median_ms"], 1.5)
        self.assertAlmostEqual(result["protected_median_ms"], 2.0)

    def test_excludes_blocked_and_non_equivalent_pairs_with_reasons(self):
        case = freeze([sample(id="B1", split="tuning")]).cases[0]
        responses = iter(
            [
                # Pair 0: protected blocked
                ProbeResponse(200, True, "h", 0, 1.0),
                ProbeResponse(403, False, None, None, 0.8),
                # Pair 1: status mismatch (baseline 200, protected 500)
                ProbeResponse(500, True, "h", 0, 1.0),
                ProbeResponse(200, True, "h", 0, 1.0),
                # Pair 2: body bytes mismatch
                ProbeResponse(200, True, "h", 10, 1.0),
                ProbeResponse(200, True, "h", 12, 1.5),
                # Pair 3: valid pair
                ProbeResponse(200, True, "h", 10, 2.0),
                ProbeResponse(200, True, "h", 10, 1.2),
            ]
        )
        result = measure_overhead(
            [case],
            warmup=0,
            repetitions=4,
            sender=lambda target, _case: next(responses),
        )
        self.assertEqual(result["valid_pairs"], 1)
        self.assertEqual(result["excluded_pairs"], 3)
        self.assertEqual(
            result["excluded_reasons"],
            {
                "protected_blocked": 1,
                "status_mismatch": 1,
                "body_bytes_mismatch": 1,
            },
        )
        self.assertAlmostEqual(result["median_paired_overhead_ms"], 0.8)

    def test_summarize_pairs_empty_returns_none(self):
        summary = summarize_pairs([], {"protected_blocked": 2})
        self.assertEqual(summary["valid_pairs"], 0)
        self.assertEqual(summary["excluded_pairs"], 2)
        self.assertIsNone(summary["baseline_median_ms"])
        self.assertIsNone(summary["protected_median_ms"])
        self.assertIsNone(summary["baseline_p95_ms"])
        self.assertIsNone(summary["protected_p95_ms"])
        self.assertIsNone(summary["median_paired_overhead_ms"])

    def test_external_target_rejected(self):
        case = freeze([sample(id="B1", split="tuning")]).cases[0]
        with self.assertRaises(ValueError):
            measure_overhead([case], target="http://example.com")

    def test_save_latency_run_is_immutable(self):
        db = connect(":memory:")
        self.addCleanup(db.close)
        ds = freeze([sample(id="B1", split="tuning")])
        did = save_dataset(db, ds, ds.manifest("shop", "1", "synthetic", "NOASSERTION"))
        cid = save_config(
            db,
            Configuration(1, 5, "3.0.14", "3.3.7", "a" * 64),
        )
        summary = summarize_pairs([(1.0, 1.5), (1.2, 1.4)], {})
        lid = save_latency_run(db, did, cid, warmup=2, repetitions=2, summary=summary)
        row = db.execute(
            "SELECT latency_id, valid_pairs, excluded_pairs FROM latency_runs WHERE latency_id=?",
            (lid,),
        ).fetchone()
        self.assertEqual((row["valid_pairs"], row["excluded_pairs"]), (2, 0))
        with self.assertRaises(Exception):
            db.execute("DELETE FROM latency_runs WHERE latency_id=?", (lid,))
