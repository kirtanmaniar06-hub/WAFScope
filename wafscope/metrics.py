"""WAFScope | Metrics | Count verified inbound decisions once per case."""

from collections import Counter, defaultdict
from math import ceil
from statistics import median


def role(rule):
    if rule in {"10001", "10002", "10003"}:
        return "control"
    if rule.startswith(("949", "959", "980")):
        return "evaluation"
    return "detection"


def classify_case(label, source, outcome):
    if outcome not in {"allowed", "blocked", "shop-denied"}:
        return "invalid"
    if source == "policy-controls-v1":
        return None
    if label == "security":
        return "TP" if outcome == "blocked" else "FN"
    if label == "benign":
        return "FP" if outcome == "blocked" else "TN"
    raise ValueError("Unknown label")


def ratio(count, total):
    return count / total if total else None


def breakdown(groups):
    return {
        key: dict(
            blocked=counts["blocked"],
            verified=counts.total(),
            rate=ratio(counts["blocked"], counts.total()),
        )
        for key, counts in sorted(groups.items())
    }


def summarize(rows):
    counts = Counter()
    rules = Counter()
    classes, operations, controls = (defaultdict(Counter) for _ in range(3))
    times = []
    denied = 0
    for row in rows:
        outcome = row["outcome"]
        decision = row["classification"]
        counts[decision] += 1
        if decision == "invalid":
            continue
        denied += outcome == "shop-denied"
        if row["latency_ms"] is not None:
            times.append(row["latency_ms"])
        if decision is None:
            controls[row["category"]][outcome] += 1
        elif row["label"] == "benign":
            operations[row["operation"]][outcome] += 1
            if decision == "FP":
                rules.update({r for r in row["rules"] if role(r) == "detection"})
        else:
            classes[row["category"]][outcome] += 1
    times.sort()
    tp, tn, fp, fn = (counts[key] for key in ("TP", "TN", "FP", "FN"))
    total = counts.total()
    return dict(
        tp=tp,
        tn=tn,
        fp=fp,
        fn=fn,
        invalid=counts["invalid"],
        shop_denied=denied,
        detection_rate=ratio(tp, tp + fn),
        false_negative_rate=ratio(fn, tp + fn),
        false_positive_rate=ratio(fp, tn + fp),
        f1=ratio(2 * tp, 2 * tp + fp + fn) if tp + fn else None,
        precision=ratio(tp, tp + fp) if tp + fn else None,
        evidence_completeness=ratio(total - counts["invalid"], total),
        controls=breakdown(controls),
        classes=breakdown(classes),
        operations=breakdown(operations),
        top_fp_rules=dict(sorted(rules.items(), key=lambda x: (-x[1], x[0]))),
        latency_ms=dict(
            count=len(times),
            median=median(times) if times else None,
            p95=times[ceil(0.95 * len(times)) - 1] if times else None,
        ),
    )
