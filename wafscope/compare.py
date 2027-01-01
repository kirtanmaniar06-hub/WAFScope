"""WAFScope | Compare | Diff two immutable runs from SQLite snapshots."""

from collections import Counter
import json
from typing import Any

from .latency import paired_summary
from .metrics import role, summarize

CONFIG_SETTINGS = (
    "level",
    "threshold",
    "engine",
    "crs",
    "exclusions",
    "rendered_hash",
    "config_hash",
)


def _validate_run_id(run_id: Any) -> int:
    if type(run_id) is not int or run_id <= 0:
        raise ValueError(f"invalid run ID: {run_id!r}")
    return run_id


def _load_run_snapshot(db, run_id: int) -> dict[str, Any]:
    row = db.execute(
        """SELECT r.run_id, r.dataset_id, r.config_id, r.status, r.attempted,
        r.completed, r.effective_settings, r.started_at, r.ended_at, r.error,
        r.image_digest,
        d.name AS dataset_name, d.version AS dataset_version,
        d.content_hash AS dataset_hash, d.record_count AS dataset_record_count,
        c.level, c.threshold, c.engine, c.crs, c.exclusions,
        c.rendered_hash, c.config_hash, c.prior_id
        FROM runs r
        LEFT JOIN datasets d USING(dataset_id)
        LEFT JOIN configurations c USING(config_id)
        WHERE r.run_id=?""",
        (run_id,),
    ).fetchone()
    if row is None:
        raise KeyError(run_id)
    meta = dict(row)
    settings = json.loads(meta["effective_settings"]) if meta["effective_settings"] else {}
    if not isinstance(settings, dict):
        raise ValueError("Invalid stored run settings")
    meta["split"] = settings.get("split")
    meta["planned"] = settings.get("planned")
    meta["exclusions"] = json.loads(meta["exclusions"]) if meta["exclusions"] else []

    records = db.execute(
        """SELECT r.result_id, r.case_id, r.http_status, r.upstream_status,
        r.outcome, r.classification, r.latency_ms, r.audit_ref,
        r.evidence_status, r.error,
        t.label, t.category, t.operation, t.source, t.split AS case_split,
        group_concat(m.rule_id) AS matched
        FROM results r
        JOIN test_cases t USING(dataset_id, case_id)
        LEFT JOIN rule_matches m USING(result_id)
        WHERE r.run_id=?
        GROUP BY r.result_id
        ORDER BY r.case_id""",
        (run_id,),
    ).fetchall()
    cases = {}
    summary_rows = []
    for rec in records:
        rules = sorted(set(rec["matched"].split(","))) if rec["matched"] else []
        entry = {
            "case_id": rec["case_id"],
            "label": rec["label"],
            "category": rec["category"],
            "operation": rec["operation"],
            "source": rec["source"],
            "outcome": rec["outcome"],
            "http_status": rec["http_status"],
            "upstream_status": rec["upstream_status"],
            "classification": rec["classification"],
            "latency_ms": rec["latency_ms"],
            "audit_ref": rec["audit_ref"],
            "evidence_status": rec["evidence_status"],
            "error": rec["error"],
            "rules": rules,
        }
        cases[rec["case_id"]] = entry
        summary_rows.append(entry)

    return {
        "meta": meta,
        "cases": cases,
        "summary": summarize(summary_rows),
    }


def _diff_configs(base_meta: dict[str, Any], cand_meta: dict[str, Any]) -> list[dict[str, Any]]:
    diffs = []
    for setting in CONFIG_SETTINGS:
        prev = base_meta.get(setting)
        new = cand_meta.get(setting)
        if setting == "exclusions":
            prev_list = list(prev) if prev is not None else []
            new_list = list(new) if new is not None else []
            if prev_list == new_list:
                change_type = "unchanged"
            elif not prev_list and new_list:
                change_type = "added"
            elif prev_list and not new_list:
                change_type = "removed"
            else:
                change_type = "changed"
            diffs.append(
                {
                    "setting": setting,
                    "previous": prev_list,
                    "new": new_list,
                    "change_type": change_type,
                }
            )
            continue
        change_type = "unchanged" if prev == new else "changed"
        diffs.append(
            {
                "setting": setting,
                "previous": prev,
                "new": new,
                "change_type": change_type,
            }
        )
    return diffs


def _rate_delta(prev: float | None, new: float | None) -> dict[str, float | None]:
    if prev is None or new is None:
        return {"previous": prev, "new": new, "delta": None, "delta_pp": None}
    delta = new - prev
    return {
        "previous": prev,
        "new": new,
        "delta": delta,
        "delta_pp": round(delta * 100.0, 6),
    }


def _num_delta(prev: int | float | None, new: int | float | None) -> dict[str, int | float | None]:
    if prev is None or new is None:
        return {"previous": prev, "new": new, "delta": None}
    return {"previous": prev, "new": new, "delta": new - prev}


def _case_record(base: dict[str, Any], cand: dict[str, Any]) -> dict[str, Any]:
    return {
        "case_id": base["case_id"],
        "label": base["label"],
        "category": base["category"],
        "operation": base["operation"],
        "source": base["source"],
        "previous": {
            "outcome": base["outcome"],
            "http_status": base["http_status"],
            "classification": base["classification"],
            "rules": base["rules"],
            "audit_ref": base["audit_ref"],
        },
        "new": {
            "outcome": cand["outcome"],
            "http_status": cand["http_status"],
            "classification": cand["classification"],
            "rules": cand["rules"],
            "audit_ref": cand["audit_ref"],
        },
    }


def _diff_cases(base_cases: dict[str, Any], cand_cases: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    buckets: dict[str, list[dict[str, Any]]] = {
        "allowed_to_blocked": [],
        "blocked_to_allowed": [],
        "new_false_positives": [],
        "resolved_false_positives": [],
        "new_missed_security": [],
        "new_detected_security": [],
        "policy_controls_changed": [],
        "unchanged": [],
        "invalid": [],
        "unmatched_base": [],
        "unmatched_candidate": [],
    }
    all_ids = sorted(base_cases.keys() | cand_cases.keys())
    for cid in all_ids:
        if cid not in cand_cases:
            buckets["unmatched_base"].append(base_cases[cid])
            continue
        if cid not in base_cases:
            buckets["unmatched_candidate"].append(cand_cases[cid])
            continue
        b = base_cases[cid]
        c = cand_cases[cid]
        rec = _case_record(b, c)
        if b["outcome"] == "invalid" or c["outcome"] == "invalid":
            buckets["invalid"].append(rec)
            continue
        prev_out, new_out = b["outcome"], c["outcome"]
        if prev_out != "blocked" and new_out == "blocked":
            buckets["allowed_to_blocked"].append(rec)
        elif prev_out == "blocked" and new_out != "blocked":
            buckets["blocked_to_allowed"].append(rec)
        if b["source"] == "policy-controls-v1" or c["source"] == "policy-controls-v1":
            if prev_out != new_out:
                buckets["policy_controls_changed"].append(rec)
            else:
                buckets["unchanged"].append(rec)
            continue
        prev_cls, new_cls = b["classification"], c["classification"]
        if prev_cls == "TN" and new_cls == "FP":
            buckets["new_false_positives"].append(rec)
        elif prev_cls == "FP" and new_cls == "TN":
            buckets["resolved_false_positives"].append(rec)
        elif prev_cls == "TP" and new_cls == "FN":
            buckets["new_missed_security"].append(rec)
        elif prev_cls == "FN" and new_cls == "TP":
            buckets["new_detected_security"].append(rec)
        elif prev_out == new_out:
            buckets["unchanged"].append(rec)
    return buckets


def _diff_breakdown(base_groups: dict[str, Any], cand_groups: dict[str, Any]) -> dict[str, Any]:
    result = {}
    for key in sorted(base_groups.keys() | cand_groups.keys()):
        b = base_groups.get(key)
        c = cand_groups.get(key)
        prev_blocked = b["blocked"] if b else 0
        prev_verified = b["verified"] if b else 0
        prev_rate = b["rate"] if b else None
        new_blocked = c["blocked"] if c else 0
        new_verified = c["verified"] if c else 0
        new_rate = c["rate"] if c else None
        rate_diff = _rate_delta(prev_rate, new_rate)
        result[key] = {
            "previous_blocked": prev_blocked,
            "previous_verified": prev_verified,
            "previous_rate": prev_rate,
            "new_blocked": new_blocked,
            "new_verified": new_verified,
            "new_rate": new_rate,
            "blocked_delta": new_blocked - prev_blocked,
            "rate_delta": rate_diff["delta"],
            "rate_delta_pp": rate_diff["delta_pp"],
        }
    return result


def _diff_rules(base_cases: dict[str, Any], cand_cases: dict[str, Any]) -> dict[str, Any]:
    def count_fp_rules(cases):
        counts: Counter[str] = Counter()
        for entry in cases.values():
            if entry["classification"] == "FP":
                counts.update(r for r in entry["rules"] if role(r) == "detection")
        return counts

    b_counts = count_fp_rules(base_cases)
    c_counts = count_fp_rules(cand_cases)
    added, removed, increased, decreased, unchanged = {}, {}, {}, {}, {}
    for rule_id in sorted(b_counts.keys() | c_counts.keys()):
        prev = b_counts.get(rule_id, 0)
        new = c_counts.get(rule_id, 0)
        if prev == 0:
            added[rule_id] = new
        elif new == 0:
            removed[rule_id] = prev
        elif new > prev:
            increased[rule_id] = {"previous": prev, "new": new, "delta": new - prev}
        elif new < prev:
            decreased[rule_id] = {"previous": prev, "new": new, "delta": new - prev}
        else:
            unchanged[rule_id] = new
    return {
        "added": added,
        "removed": removed,
        "increased": increased,
        "decreased": decreased,
        "unchanged": unchanged,
    }


def _check_validity(base: dict[str, Any], cand: dict[str, Any]) -> dict[str, Any]:
    bm, cm = base["meta"], cand["meta"]
    dataset_hash_match = bm["dataset_hash"] is not None and bm["dataset_hash"] == cm["dataset_hash"]
    dataset_version_match = (
        bm["dataset_name"] is not None
        and bm["dataset_name"] == cm["dataset_name"]
        and bm["dataset_version"] == cm["dataset_version"]
    )
    split_match = bm["split"] is not None and bm["split"] == cm["split"]
    both_completed = bm["status"] == "completed" and cm["status"] == "completed"
    evidence_complete = (
        base["summary"]["invalid"] == 0
        and cand["summary"]["invalid"] == 0
        and all(c["evidence_status"] == "verified" for c in base["cases"].values())
        and all(c["evidence_status"] == "verified" for c in cand["cases"].values())
    )
    configs_present = bm["config_id"] is not None and cm["config_id"] is not None
    base_eligible = {
        cid for cid, c in base["cases"].items() if c["source"] != "policy-controls-v1"
    }
    cand_eligible = {
        cid for cid, c in cand["cases"].items() if c["source"] != "policy-controls-v1"
    }
    eligible_sets_match = base_eligible == cand_eligible

    reasons = []
    if not dataset_hash_match:
        reasons.append("different dataset content hashes")
    if not dataset_version_match:
        reasons.append("different dataset names or versions")
    if not split_match:
        reasons.append("different evaluation splits")
    if not both_completed:
        reasons.append("one or both runs are not completed")
    if not evidence_complete:
        reasons.append("missing or invalid evidence in one or both runs")
    if not configs_present:
        reasons.append("missing configuration snapshot")
    if not eligible_sets_match:
        reasons.append("different sets of eligible requests")

    return {
        "mode": "comparable" if not reasons else "descriptive",
        "dataset_hash_match": dataset_hash_match,
        "dataset_version_match": dataset_version_match,
        "split_match": split_match,
        "both_completed": both_completed,
        "evidence_complete": evidence_complete,
        "configs_present": configs_present,
        "eligible_sets_match": eligible_sets_match,
        "reasons": reasons,
    }


def _run_header(snap: dict[str, Any]) -> dict[str, Any]:
    m = snap["meta"]
    return {
        "run_id": m["run_id"],
        "status": m["status"],
        "dataset_id": m["dataset_id"],
        "dataset_name": m["dataset_name"],
        "dataset_version": m["dataset_version"],
        "dataset_hash": m["dataset_hash"],
        "split": m["split"],
        "config_id": m["config_id"],
        "config_hash": m["config_hash"],
        "rendered_hash": m["rendered_hash"],
        "level": m["level"],
        "threshold": m["threshold"],
        "engine": m["engine"],
        "crs": m["crs"],
        "exclusions": m["exclusions"],
        "attempted": m["attempted"],
        "completed": m["completed"],
        "planned": m["planned"],
    }


def compare_runs(db, base_run_id: int, candidate_run_id: int) -> dict[str, Any]:
    """Compare two stored runs strictly from immutable SQLite snapshots."""
    base_id = _validate_run_id(base_run_id)
    cand_id = _validate_run_id(candidate_run_id)
    base = _load_run_snapshot(db, base_id)
    cand = _load_run_snapshot(db, cand_id)

    bs, cs = base["summary"], cand["summary"]
    validity = _check_validity(base, cand)
    return {
        "base": _run_header(base),
        "candidate": _run_header(cand),
        "validity": validity,
        "config_diff": _diff_configs(base["meta"], cand["meta"]),
        "metric_deltas": {
            "detection_rate": _rate_delta(bs["detection_rate"], cs["detection_rate"]),
            "false_positive_rate": _rate_delta(bs["false_positive_rate"], cs["false_positive_rate"]),
            "false_negative_rate": _rate_delta(bs["false_negative_rate"], cs["false_negative_rate"]),
            "f1": _rate_delta(bs["f1"], cs["f1"]),
            "precision": _rate_delta(bs["precision"], cs["precision"]),
            "evidence_completeness": _rate_delta(bs["evidence_completeness"], cs["evidence_completeness"]),
            "invalid": _num_delta(bs["invalid"], cs["invalid"]),
            "tp": _num_delta(bs["tp"], cs["tp"]),
            "tn": _num_delta(bs["tn"], cs["tn"]),
            "fp": _num_delta(bs["fp"], cs["fp"]),
            "fn": _num_delta(bs["fn"], cs["fn"]),
            "shop_denied": _num_delta(bs["shop_denied"], cs["shop_denied"]),
            "median_paired_overhead_ms": _num_delta(
                (paired_summary(db, base_id) or {}).get("median_paired_overhead_ms"),
                (paired_summary(db, cand_id) or {}).get("median_paired_overhead_ms"),
            ),
            "latency_median_ms": _num_delta(bs["latency_ms"]["median"], cs["latency_ms"]["median"]),
            "latency_p95_ms": _num_delta(bs["latency_ms"]["p95"], cs["latency_ms"]["p95"]),
        },
        "cases": _diff_cases(base["cases"], cand["cases"]),
        "operations": _diff_breakdown(bs["operations"], cs["operations"]),
        "policy_controls": _diff_breakdown(bs["controls"], cs["controls"]),
        "rules": _diff_rules(base["cases"], cand["cases"]),
    }
