"""WAFScope | Compare tests | Verify run diffs, validity checks and metric deltas."""

from dataclasses import replace
from unittest import TestCase
from uuid import uuid4

from tests.unit.test_datasets import sample
from wafscope.compare import compare_runs
from wafscope.database import connect, save_config, save_dataset
from wafscope.datasets import canonical, freeze
from wafscope.metrics import classify_case, role, summarize
from wafscope.models import Configuration


def _make_dataset(db, cases, name="shop", version="1.0.0"):
    data = freeze(cases)
    meta = data.manifest(name, version, "synthetic", "NOASSERTION")
    did = save_dataset(db, data, meta)
    return did, data


def _make_run(
    db,
    did,
    cid,
    rows,
    *,
    split="tuning",
    status="completed",
    error=None,
):
    planned = len(rows)
    with db:
        rid = db.execute(
            """INSERT INTO runs(dataset_id,config_id,started_at,status,effective_settings)
            VALUES(?,?,CURRENT_TIMESTAMP,'running',?)""",
            (did, cid, canonical({"split": split, "planned": planned})),
        ).lastrowid
        summary_rows = []
        for item in rows:
            case_id, label, category, operation, source, outcome, rules, latency_ms = (
                item
            )
            decision = classify_case(label, source, outcome)
            evidence = (
                "verified"
                if decision != "invalid"
                else ("inconsistent" if outcome == "invalid" else "missing")
            )
            http_status = (
                403
                if outcome in ("blocked", "shop-denied")
                else (200 if outcome == "allowed" else None)
            )
            upstream_status = (
                http_status if outcome in ("allowed", "shop-denied") else None
            )
            result_id = db.execute(
                """INSERT INTO results(run_id,dataset_id,case_id,marker,http_status,
                upstream_status,outcome,classification,latency_ms,audit_ref,evidence_status,error)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    rid,
                    did,
                    case_id,
                    uuid4().hex,
                    http_status,
                    upstream_status,
                    outcome,
                    decision,
                    latency_ms,
                    f"tx-{case_id}" if outcome != "invalid" else None,
                    evidence,
                    "error" if outcome == "invalid" else None,
                ),
            ).lastrowid
            db.executemany(
                "INSERT INTO rule_matches(result_id,rule_id,role) VALUES(?,?,?)",
                [(result_id, r, role(r)) for r in rules],
            )
            db.execute(
                "UPDATE runs SET attempted=attempted+1,completed=completed+? WHERE run_id=?",
                (int(evidence == "verified"), rid),
            )
            summary_rows.append(
                {
                    "label": label,
                    "category": category,
                    "operation": operation,
                    "source": source,
                    "outcome": outcome,
                    "classification": decision,
                    "rules": rules,
                    "latency_ms": latency_ms,
                }
            )
        summary = summarize(summary_rows)
        db.execute(
            """INSERT INTO run_metrics(run_id,tp,tn,fp,fn,invalid,detection_rate,
            false_positive_rate,evidence_completeness,latency_summary)
            VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (
                rid,
                summary["tp"],
                summary["tn"],
                summary["fp"],
                summary["fn"],
                summary["invalid"],
                summary["detection_rate"],
                summary["false_positive_rate"],
                summary["evidence_completeness"],
                canonical(summary["latency_ms"]),
            ),
        )
        db.execute(
            "UPDATE runs SET status=?,error=?,ended_at=CURRENT_TIMESTAMP WHERE run_id=?",
            (status, error, rid),
        )
    return rid


class CompareTests(TestCase):
    def setUp(self):
        self.db = connect(":memory:")
        self.addCleanup(self.db.close)
        self.base_cfg = Configuration(
            level=1, threshold=5, engine="3.0.14", crs="3.3.7", rendered_hash="a" * 64
        )
        self.cid1 = save_config(self.db, self.base_cfg)
        self.cid3 = save_config(
            self.db,
            replace(
                self.base_cfg,
                level=3,
                threshold=7,
                exclusions=("920272",),
                rendered_hash="b" * 64,
            ),
            prior_id=self.cid1,
        )

    def test_missing_or_invalid_run_ids(self):
        with self.assertRaises(KeyError):
            compare_runs(self.db, 1, 2)
        with self.assertRaises(ValueError):
            compare_runs(self.db, 0, 1)
        with self.assertRaises(ValueError):
            compare_runs(self.db, True, 1)

    def test_identical_runs_are_comparable_with_zero_deltas(self):
        cases = [
            sample(id="B1", path="/checkout", operation="checkout", category="checkout", split="tuning"),
            sample(id="B2", path="/search?q=a", operation="search", category="search", split="tuning"),
        ]
        did, _ = _make_dataset(self.db, cases)
        rows = [
            ("B1", "benign", "checkout", "checkout", "synthetic-shop", "allowed", (), 2.0),
            ("B2", "benign", "search", "search", "synthetic-shop", "allowed", (), 4.0),
        ]
        r1 = _make_run(self.db, did, self.cid1, rows)
        r2 = _make_run(self.db, did, self.cid1, rows)

        diff = compare_runs(self.db, r1, r2)
        self.assertEqual(diff["validity"]["mode"], "comparable")
        self.assertEqual(diff["validity"]["reasons"], [])
        self.assertEqual(diff["metric_deltas"]["false_positive_rate"]["delta"], 0.0)
        self.assertEqual(diff["metric_deltas"]["false_positive_rate"]["delta_pp"], 0.0)
        self.assertIsNone(diff["metric_deltas"]["detection_rate"]["delta"])
        self.assertIsNone(diff["metric_deltas"]["detection_rate"]["delta_pp"])
        self.assertEqual(diff["cases"]["new_false_positives"], [])
        self.assertEqual(diff["cases"]["resolved_false_positives"], [])
        self.assertEqual(len(diff["cases"]["unchanged"]), 2)
        self.assertTrue(
            all(entry["change_type"] == "unchanged" for entry in diff["config_diff"])
        )

    def test_configuration_diff_tracks_changed_and_unchanged_settings(self):
        cases = [sample(id="B1", split="tuning")]
        did, _ = _make_dataset(self.db, cases)
        rows = [("B1", "benign", "checkout", "checkout", "synthetic-shop", "allowed", (), 2.0)]
        r1 = _make_run(self.db, did, self.cid1, rows)
        r2 = _make_run(self.db, did, self.cid3, rows)

        diff = compare_runs(self.db, r1, r2)
        by_setting = {item["setting"]: item for item in diff["config_diff"]}
        self.assertEqual(by_setting["level"]["previous"], 1)
        self.assertEqual(by_setting["level"]["new"], 3)
        self.assertEqual(by_setting["level"]["change_type"], "changed")
        self.assertEqual(by_setting["threshold"]["previous"], 5)
        self.assertEqual(by_setting["threshold"]["new"], 7)
        self.assertEqual(by_setting["threshold"]["change_type"], "changed")
        self.assertEqual(by_setting["exclusions"]["previous"], [])
        self.assertEqual(by_setting["exclusions"]["new"], ["920272"])
        self.assertEqual(by_setting["exclusions"]["change_type"], "added")
        self.assertEqual(by_setting["crs"]["change_type"], "unchanged")
        self.assertEqual(by_setting["engine"]["change_type"], "unchanged")

    def test_fp_transitions_and_unchanged_aggregate_rate_still_show_case_changes(self):
        cases = [
            sample(id="B1", path="/checkout/1", operation="checkout", category="checkout", split="tuning"),
            sample(id="B2", path="/checkout/2", operation="checkout", category="checkout", split="tuning"),
        ]
        did, _ = _make_dataset(self.db, cases)
        r1 = _make_run(
            self.db,
            did,
            self.cid1,
            [
                ("B1", "benign", "checkout", "checkout", "synthetic-shop", "blocked", ("920272", "949110"), 2.0),
                ("B2", "benign", "checkout", "checkout", "synthetic-shop", "allowed", (), 2.0),
            ],
        )
        r2 = _make_run(
            self.db,
            did,
            self.cid3,
            [
                ("B1", "benign", "checkout", "checkout", "synthetic-shop", "allowed", (), 3.0),
                ("B2", "benign", "checkout", "checkout", "synthetic-shop", "blocked", ("920273", "949110"), 3.0),
            ],
        )
        diff = compare_runs(self.db, r1, r2)
        self.assertEqual(diff["metric_deltas"]["false_positive_rate"]["delta"], 0.0)
        self.assertEqual(diff["metric_deltas"]["false_positive_rate"]["delta_pp"], 0.0)
        self.assertEqual([c["case_id"] for c in diff["cases"]["resolved_false_positives"]], ["B1"])
        self.assertEqual([c["case_id"] for c in diff["cases"]["new_false_positives"]], ["B2"])
        self.assertEqual([c["case_id"] for c in diff["cases"]["allowed_to_blocked"]], ["B2"])
        self.assertEqual([c["case_id"] for c in diff["cases"]["blocked_to_allowed"]], ["B1"])
        self.assertEqual(diff["rules"]["added"], {"920273": 1})
        self.assertEqual(diff["rules"]["removed"], {"920272": 1})
        self.assertEqual(diff["operations"]["checkout"]["blocked_delta"], 0)
        self.assertEqual(diff["operations"]["checkout"]["rate_delta_pp"], 0.0)

    def test_security_transitions_and_percentage_points(self):
        cases = [
            sample(id="S1", label="security", category="sqli", operation="search", expected="blocked", path="/s?a=1", split="tuning"),
            sample(id="S2", label="security", category="xss", operation="reviews", expected="blocked", path="/s?a=2", split="tuning"),
            sample(id="B1", path="/b1", operation="browsing", category="browsing", split="tuning"),
            sample(id="B2", path="/b2", operation="browsing", category="browsing", split="tuning"),
            sample(id="C1", label="security", category="sqli", operation="search", expected="blocked", source="policy-controls-v1", path="/c1", split="tuning"),
        ]
        did, _ = _make_dataset(self.db, cases)
        r1 = _make_run(
            self.db,
            did,
            self.cid1,
            [
                ("S1", "security", "sqli", "search", "synthetic-shop", "blocked", ("942100", "949110"), 2.0),
                ("S2", "security", "xss", "reviews", "synthetic-shop", "allowed", (), 2.0),
                ("B1", "benign", "browsing", "browsing", "synthetic-shop", "allowed", (), 2.0),
                ("B2", "benign", "browsing", "browsing", "synthetic-shop", "allowed", (), 2.0),
                ("C1", "security", "sqli", "search", "policy-controls-v1", "allowed", (), 2.0),
            ],
        )
        r2 = _make_run(
            self.db,
            did,
            self.cid3,
            [
                ("S1", "security", "sqli", "search", "synthetic-shop", "allowed", (), 4.0),
                ("S2", "security", "xss", "reviews", "synthetic-shop", "blocked", ("941100", "949110"), 4.0),
                ("B1", "benign", "browsing", "browsing", "synthetic-shop", "blocked", ("920272", "949110"), 4.0),
                ("B2", "benign", "browsing", "browsing", "synthetic-shop", "allowed", (), 4.0),
                ("C1", "security", "sqli", "search", "policy-controls-v1", "blocked", ("942100", "949110"), 4.0),
            ],
        )
        diff = compare_runs(self.db, r1, r2)
        self.assertEqual([c["case_id"] for c in diff["cases"]["new_missed_security"]], ["S1"])
        self.assertEqual([c["case_id"] for c in diff["cases"]["new_detected_security"]], ["S2"])
        self.assertEqual([c["case_id"] for c in diff["cases"]["policy_controls_changed"]], ["C1"])
        self.assertEqual(diff["metric_deltas"]["false_positive_rate"]["previous"], 0.0)
        self.assertEqual(diff["metric_deltas"]["false_positive_rate"]["new"], 0.5)
        self.assertEqual(diff["metric_deltas"]["false_positive_rate"]["delta"], 0.5)
        self.assertEqual(diff["metric_deltas"]["false_positive_rate"]["delta_pp"], 50.0)
        self.assertEqual(diff["metric_deltas"]["detection_rate"]["previous"], 0.5)
        self.assertEqual(diff["metric_deltas"]["detection_rate"]["new"], 0.5)
        self.assertEqual(diff["metric_deltas"]["detection_rate"]["delta_pp"], 0.0)
        self.assertEqual(diff["operations"]["browsing"]["new_blocked"], 1)
        self.assertEqual(diff["operations"]["browsing"]["blocked_delta"], 1)
        self.assertEqual(diff["operations"]["browsing"]["rate_delta_pp"], 50.0)
        # Policy control agreement stays separate
        self.assertEqual(diff["policy_controls"]["sqli"]["previous_rate"], 0.0)
        self.assertEqual(diff["policy_controls"]["sqli"]["new_rate"], 1.0)
        self.assertEqual(diff["policy_controls"]["sqli"]["rate_delta_pp"], 100.0)

    def test_incompatible_datasets_versions_splits_mark_descriptive(self):
        d1, _ = _make_dataset(self.db, [sample(id="B1", path="/a", split="tuning")], name="shop", version="1.0.0")
        d2, _ = _make_dataset(self.db, [sample(id="B1", path="/a", split="tuning")], name="shop", version="2.0.0")
        d3, _ = _make_dataset(self.db, [sample(id="B2", path="/b", split="tuning")], name="shop", version="3.0.0")
        d_eval, _ = _make_dataset(self.db, [sample(id="B1", path="/a", split="evaluation")], name="shop", version="4.0.0")

        r1 = _make_run(self.db, d1, self.cid1, [("B1", "benign", "checkout", "checkout", "synthetic-shop", "allowed", (), 1.0)])
        r_ver = _make_run(self.db, d2, self.cid1, [("B1", "benign", "checkout", "checkout", "synthetic-shop", "allowed", (), 1.0)])
        r_hash = _make_run(self.db, d3, self.cid1, [("B2", "benign", "checkout", "checkout", "synthetic-shop", "allowed", (), 1.0)])
        r_split = _make_run(self.db, d_eval, self.cid1, [("B1", "benign", "checkout", "checkout", "synthetic-shop", "allowed", (), 1.0)], split="evaluation")

        diff_ver = compare_runs(self.db, r1, r_ver)
        self.assertEqual(diff_ver["validity"]["mode"], "descriptive")
        self.assertFalse(diff_ver["validity"]["dataset_version_match"])

        diff_hash = compare_runs(self.db, r1, r_hash)
        self.assertEqual(diff_hash["validity"]["mode"], "descriptive")
        self.assertFalse(diff_hash["validity"]["dataset_hash_match"])
        self.assertEqual([c["case_id"] for c in diff_hash["cases"]["unmatched_base"]], ["B1"])
        self.assertEqual([c["case_id"] for c in diff_hash["cases"]["unmatched_candidate"]], ["B2"])

        diff_split = compare_runs(self.db, r1, r_split)
        self.assertEqual(diff_split["validity"]["mode"], "descriptive")
        self.assertFalse(diff_split["validity"]["split_match"])

    def test_incomplete_run_and_invalid_results_mark_descriptive_and_preserve_none(self):
        did, _ = _make_dataset(self.db, [sample(id="B1", path="/a", split="tuning")])
        r1 = _make_run(self.db, did, self.cid1, [("B1", "benign", "checkout", "checkout", "synthetic-shop", "allowed", (), 1.0)])
        r2 = _make_run(
            self.db,
            did,
            self.cid3,
            [("B1", "benign", "checkout", "checkout", "synthetic-shop", "invalid", (), None)],
            status="incomplete",
            error="Invalid results",
        )
        diff = compare_runs(self.db, r1, r2)
        self.assertEqual(diff["validity"]["mode"], "descriptive")
        self.assertFalse(diff["validity"]["both_completed"])
        self.assertFalse(diff["validity"]["evidence_complete"])
        self.assertEqual([c["case_id"] for c in diff["cases"]["invalid"]], ["B1"])
        self.assertIsNone(diff["metric_deltas"]["false_positive_rate"]["new"])
        self.assertIsNone(diff["metric_deltas"]["false_positive_rate"]["delta"])
        self.assertIsNone(diff["metric_deltas"]["detection_rate"]["previous"])
        self.assertIsNone(diff["metric_deltas"]["detection_rate"]["new"])
