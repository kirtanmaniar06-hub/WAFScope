"""WAFScope | Metrics | Test denominators and evidence handling."""

import unittest
from wafscope.metrics import classify_case, summarize


def row(label, decision, source="reviewed", rules=(), ms=1):
    return dict(
        label=label,
        outcome=decision,
        source=source,
        category="sqli",
        operation="search",
        rules=rules,
        latency_ms=ms,
        classification=classify_case(label, source, decision),
    )


class Metrics(unittest.TestCase):
    def test_confusion_and_top_rules(self):
        result = summarize(
            [
                row("benign", "allowed"),
                row("security", "allowed"),
                row("security", "blocked"),
                row("benign", "blocked", rules=("920272", "920272", "949110")),
            ]
        )
        self.assertEqual([result[k] for k in ("tp", "fp", "tn", "fn")], [1] * 4)
        for key in (
            "detection_rate",
            "false_positive_rate",
            "false_negative_rate",
            "precision",
        ):
            self.assertEqual(result[key], 0.5)
        self.assertEqual(result["operations"]["search"]["rate"], 0.5)
        self.assertEqual(result["classes"]["sqli"]["rate"], 0.5)
        self.assertEqual(result["top_fp_rules"], {"920272": 1})

    def test_empty_denominators(self):
        result = summarize([])
        for key in (
            "detection_rate",
            "evidence_completeness",
            "false_positive_rate",
            "precision",
        ):
            self.assertIsNone(result[key])

    def test_no_control_in_detection(self):
        result = summarize(
            [
                row("security", "blocked", "policy-controls-v1"),
                row("security", "allowed", "policy-controls-v1"),
            ]
        )
        self.assertEqual(result["controls"]["sqli"]["rate"], 0.5)
        self.assertIsNone(result["detection_rate"])
        self.assertEqual(result["tp"] + result["fn"], 0)

    def test_missing_and_backend_denial(self):
        result = summarize([row("benign", "shop-denied"), row("benign", "invalid")])
        self.assertEqual(result["invalid"], 1)
        self.assertEqual(result["shop_denied"], 1)
        self.assertEqual(result["evidence_completeness"], 0.5)
        self.assertEqual(result["tn"], 1)
        self.assertEqual(result["fp"], 0)

    def test_percentiles_ignore_invalid(self):
        result = summarize(
            [row("benign", "allowed", ms=i) for i in range(1, 21)]
            + [row("benign", "invalid", ms=900)]
        )
        self.assertEqual(result["latency_ms"], {"count": 20, "median": 10.5, "p95": 19})
