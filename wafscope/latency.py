"""WAFScope | Latency | Measure paired WAF overhead against a local baseline."""

from collections import Counter
from contextlib import closing
from dataclasses import dataclass
from http.client import HTTPConnection, HTTPException
from hashlib import sha256
import json
from math import ceil, isfinite
from statistics import median
import time
from typing import Callable, Iterable
from uuid import uuid4

from .datasets import canonical
from .models import Case

BASELINE_PORT = 18083
PROTECTED_PORT = 18080
LAB_HOST = "127.0.0.1"


@dataclass(frozen=True)
class ProbeResponse:
    status: int | None
    shop_reached: bool
    target_hash: str | None
    body_bytes: int | None
    elapsed_ms: float | None
    error: str | None = None


def _percentile_95(values: list[float]) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    return ordered[ceil(0.95 * len(ordered)) - 1]


def validate_measurement_cases(cases: Iterable[Case]) -> tuple[Case, ...]:
    """Allow only approved synthetic benign cases for overhead measurement."""
    selected = tuple(cases)
    if not selected:
        raise ValueError("at least one benign measurement case is required")
    for case in selected:
        if case.label != "benign" or case.source == "policy-controls-v1":
            raise ValueError(f"case {case.id} is not an approved benign measurement case")
    return selected


def _send_local(target: str, case: Case, expected_config=None) -> ProbeResponse:
    """Send one sequential request to the private loopback lab only."""
    port = BASELINE_PORT if target == "baseline" else PROTECTED_PORT
    body = case.body.encode("utf-8") if case.body else None
    headers = {
        "Host": "shop.local",
        "User-Agent": "WAFScope-Latency/0.1",
        "Accept": "text/plain",
        "X-Lab-ID": uuid4().hex,
    }
    headers.update(case.headers)
    try:
        with closing(HTTPConnection(LAB_HOST, port, timeout=5)) as conn:
            start = time.perf_counter_ns()
            conn.request(case.method, case.path, body=body, headers=headers)
            res = conn.getresponse()
            res.read()
            elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000.0
        raw_bytes = res.getheader("X-Shop-Bytes")
        if res.getheader("X-Lab-Mode") != target:
            raise RuntimeError("Unexpected latency listener")
        if expected_config and res.getheader("X-Lab-Config") != expected_config:
            raise RuntimeError("Configuration changed during latency measurement")
        if res.status == 200 and (
            res.getheader("X-Shop-Target") != sha256(case.path.encode()).hexdigest()
            or raw_bytes != str(len(body or b""))
        ):
            return ProbeResponse(res.status, False, None, None, elapsed_ms, "receipt")
        return ProbeResponse(
            status=res.status,
            shop_reached=res.getheader("X-Shop") == "reached",
            target_hash=res.getheader("X-Shop-Target"),
            body_bytes=int(raw_bytes) if raw_bytes and raw_bytes.isdigit() else None,
            elapsed_ms=elapsed_ms,
        )
    except (OSError, HTTPException, ValueError) as exc:
        return ProbeResponse(
            status=None,
            shop_reached=False,
            target_hash=None,
            body_bytes=None,
            elapsed_ms=None,
            error=type(exc).__name__,
        )


def _pair_exclusion_reason(base: ProbeResponse, prot: ProbeResponse) -> str | None:
    if "receipt" in (base.error, prot.error):
        return "invalid_receipt"
    if base.error or prot.error or base.elapsed_ms is None or prot.elapsed_ms is None:
        return "transport_error"
    if prot.status == 403 and not prot.shop_reached:
        return "protected_blocked"
    if base.status != prot.status:
        return "status_mismatch"
    if base.status != 200 or not base.shop_reached or not prot.shop_reached:
        return "non_ok_or_unreached"
    if base.target_hash != prot.target_hash:
        return "target_mismatch"
    if base.body_bytes != prot.body_bytes:
        return "body_bytes_mismatch"
    return None


def summarize_pairs(
    valid_pairs: list[tuple[float, float]],
    excluded_reasons: dict[str, int],
) -> dict:
    """Summarize valid (baseline_ms, protected_ms) pairs without clamping noise."""
    if any(not isfinite(t) or t < 0 for pair in valid_pairs for t in pair):
        raise ValueError("Raw timing samples must be finite and non-negative")
    baseline_times = [b for b, _ in valid_pairs]
    protected_times = [p for _, p in valid_pairs]
    diffs = [p - b for b, p in valid_pairs]
    excluded_total = sum(excluded_reasons.values())
    return {
        "valid_pairs": len(valid_pairs),
        "excluded_pairs": excluded_total,
        "excluded_reasons": dict(sorted(excluded_reasons.items())),
        "baseline_median_ms": median(baseline_times) if baseline_times else None,
        "protected_median_ms": median(protected_times) if protected_times else None,
        "baseline_p95_ms": _percentile_95(baseline_times),
        "protected_p95_ms": _percentile_95(protected_times),
        "median_paired_overhead_ms": median(diffs) if diffs else None,
        "min_paired_overhead_ms": min(diffs) if diffs else None,
        "max_paired_overhead_ms": max(diffs) if diffs else None,
        "methodology": (
            "Sequential alternating paired measurements after warm-up using the "
            "same isolated NGINX proxy and local shop (ModSecurity disabled on 127.0.0.1:18083 "
            "vs ModSecurity enabled on 127.0.0.1:18080) with monotonic high-resolution timing."
        ),
        "limitations": [
            "Measures sequential single-client loopback latency, not concurrent production throughput.",
            "Negative paired differences reflect normal OS/scheduling jitter and are preserved.",
            "Blocked, invalid, or non-equivalent pairs are excluded and counted by reason.",
        ],
    }


def measure_overhead(
    cases: Iterable[Case],
    *,
    warmup: int = 5,
    repetitions: int = 20,
    target: str | None = None,
    expected_config: str | None = None,
    sender: Callable[[str, Case], ProbeResponse] | None = None,
) -> dict:
    """Run warm-up and alternating paired latency measurements inside the local lab."""
    if target is not None:
        raise ValueError("external targets are not permitted; latency runs only on loopback")
    if type(warmup) is not int or warmup < 0:
        raise ValueError("warmup must be a non-negative integer")
    if type(repetitions) is not int or repetitions <= 0:
        raise ValueError("repetitions must be a positive integer")
    approved = validate_measurement_cases(cases)

    def send(role, case):
        try:
            if sender is not None:
                return sender(role, case)
            return _send_local(role, case, expected_config)
        except (OSError, HTTPException) as exc:
            return ProbeResponse(None, False, None, None, None, type(exc).__name__)

    # Warm-up pairs (discarded)
    for idx in range(warmup):
        case = approved[idx % len(approved)]
        order = ("baseline", "protected") if idx % 2 == 0 else ("protected", "baseline")
        for role_name in order:
            send(role_name, case)

    valid_pairs: list[tuple[float, float]] = []
    excluded: Counter[str] = Counter()

    for idx in range(repetitions):
        case = approved[idx % len(approved)]
        order = ("baseline", "protected") if idx % 2 == 0 else ("protected", "baseline")
        observed: dict[str, ProbeResponse] = {}
        for role_name in order:
            observed[role_name] = send(role_name, case)
        base_res = observed["baseline"]
        prot_res = observed["protected"]
        reason = _pair_exclusion_reason(base_res, prot_res)
        if reason is not None:
            excluded[reason] += 1
        else:
            valid_pairs.append((base_res.elapsed_ms, prot_res.elapsed_ms))

    summary = summarize_pairs(valid_pairs, dict(excluded))
    summary["warmup"] = warmup
    summary["repetitions"] = repetitions
    summary["case_count"] = len(approved)
    return summary


def save_latency_run(
    db,
    dataset_id: int,
    config_id: int,
    *,
    warmup: int,
    repetitions: int,
    summary: dict,
) -> int:
    """Persist an immutable paired latency measurement summary in SQLite."""
    with db:
        return db.execute(
            """INSERT INTO latency_runs
            (dataset_id, config_id, warmup, repetitions, valid_pairs, excluded_pairs, summary)
            VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                dataset_id,
                config_id,
                warmup,
                repetitions,
                summary["valid_pairs"],
                summary["excluded_pairs"],
                canonical(summary),
            ),
        ).lastrowid


def paired_summary(db, run_id):
    """Older independent timing snapshots have no run association."""
    row = db.execute(
        """SELECT l.summary FROM latency_runs l JOIN runs r USING(dataset_id,config_id)
           WHERE r.run_id=? AND json_extract(l.summary,'$.run_id')=r.run_id""",
        (run_id,),
    ).fetchone()
    return json.loads(row[0]) if row else None
