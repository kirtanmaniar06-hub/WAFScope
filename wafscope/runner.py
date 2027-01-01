"""WAFScope | Replay | Evaluate reviewed workloads in the Compose lab."""

import argparse
from contextlib import closing, contextmanager
from dataclasses import dataclass
from http.client import HTTPConnection, HTTPException
import json
from pathlib import Path
import re
import os
import signal
import sqlite3
import sys
import time
from uuid import uuid4

from .audit import checkpoint, lookup, verify_level
from .classifier import receipt
from .database import connect, read_dataset, save_config, save_dataset
from .datasets import canonical, load_dataset
from .latency import measure_overhead, save_latency_run, paired_summary
from .metrics import classify_case, role, summarize
from .models import Configuration

AUDIT = Path("/evidence/audit.json")
HISTORY = Path("/history")
DATA = Path(__file__).resolve().parents[1] / "datasets"
CONTENT_HASH = "a7658f8dc3535ff74cb738c29bf413048edf580fbb78fe75f4300cb36d03a8dc"


@dataclass(frozen=True)
class Observation:
    outcome: str
    status: int | None
    upstream: int | None
    elapsed: float | None
    reference: str | None
    rules: tuple[str, ...]
    error: str | None = None


def bundled():
    manifest = json.loads((DATA / "manifest.json").read_text(encoding="utf-8"))
    data = load_dataset(DATA / "default.jsonl", manifest)
    if data.content_hash != CONTENT_HASH or data.warnings:
        raise ValueError("Expected the reviewed WAFScope 1.0.0 dataset")
    return data, manifest


def _exchange(marker, case=None):
    """The only destination is the shared loopback listener. Never follow redirects."""
    method, path, body = (
        ("GET", "/ready", None)
        if case is None
        else (case.method, case.path, case.body.encode() or None)
    )
    headers = {
        "Host": "shop.local",
        "User-Agent": "WAFScope/0.1",
        "Accept": "text/plain",
        "X-Lab-ID": marker,
    }
    if case is not None:
        headers.update(case.headers)
    offset, identity = checkpoint(AUDIT)
    with closing(HTTPConnection("127.0.0.1", 18080, timeout=5)) as conn:
        start = time.perf_counter()
        conn.request(method, path, body=body, headers=headers)
        res = conn.getresponse()
        res.read()
        elapsed = (time.perf_counter() - start) * 1000
    deadline = time.monotonic() + 3
    while True:
        tx = lookup(AUDIT, marker, offset, identity)
        if tx or time.monotonic() >= deadline:
            break
        time.sleep(0.01)
    if res.getheader("X-Lab-Mode") != "protected":
        raise RuntimeError("Expected a protected listener receipt")
    outcome, rules = receipt(res, tx, method, path, body)
    digest = res.getheader("X-Lab-Config")
    ref = tx.get("unique_id") if tx else None
    upstream = res.getheader("X-Lab-Upstream")
    if outcome in ("allowed", "shop-denied") and res.getheader("X-Shop-Bytes") != str(
        len(body or b"")
    ):
        outcome = "invalid"
    if (
        not isinstance(ref, str)
        or not ref
        or not re.fullmatch("[a-f0-9]{64}", digest or "")
    ):
        outcome = "invalid"
    error = None
    if outcome == "invalid":
        error = "inconsistent evidence" if tx else "missing audit record"
    return (
        Observation(
            outcome,
            res.status,
            int(upstream) if upstream and upstream.isdigit() else None,
            elapsed,
            ref,
            tuple(rules),
            error,
        ),
        tx,
        digest,
    )


def ready(level):
    probe, tx, digest = _exchange(uuid4().hex)
    if probe.outcome != "allowed":
        raise ValueError("Readiness request lacked verified shop and audit evidence")
    verify_level(tx, level)
    producer = tx["producer"]
    versions = [
        s.strip('"') for s in producer["components"] if s.startswith("OWASP_CRS/")
    ]
    values = [
        m["message"] for m in tx["messages"] if str(m["details"]["ruleId"]) == "10003"
    ]
    if len(values) != 1 or not re.fullmatch(
        r"Inbound threshold [1-9][0-9]*", values[0]
    ):
        raise ValueError("No verified inbound threshold")
    if len(versions) != 1 or producer["secrules_engine"] != "Enabled":
        raise ValueError("Expected an enforcing ModSecurity CRS instance")
    return Configuration(
        level, int(values[0].split()[-1]), producer["modsecurity"], versions[0], digest
    )


def measure(case, marker, config):
    observed, _, digest = _exchange(marker, case)
    if digest is not None and digest != config.rendered_hash:
        raise RuntimeError("Firewall configuration changed during replay")
    return observed


def _dataset_id(db, data, meta):
    row = db.execute(
        "SELECT dataset_id FROM datasets WHERE name=? AND version=?",
        (meta["name"], meta["version"]),
    ).fetchone()
    if not row:
        return save_dataset(db, data, meta)
    if read_dataset(db, row[0]) != data:
        raise ValueError("Stored version differs from bundled dataset")
    return row[0]


def _record(db, run, did, case, marker, obs):
    decision = classify_case(case.label, case.source, obs.outcome)
    evidence = (
        "verified"
        if decision != "invalid"
        else ("inconsistent" if obs.reference else "missing")
    )
    with db:
        rid = db.execute(
            """INSERT INTO results(run_id,dataset_id,case_id,marker,http_status,
            upstream_status,outcome,classification,latency_ms,audit_ref,evidence_status,error)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                run,
                did,
                case.id,
                marker,
                obs.status,
                obs.upstream,
                obs.outcome,
                decision,
                obs.elapsed,
                obs.reference,
                evidence,
                obs.error,
            ),
        ).lastrowid
        db.executemany(
            "INSERT INTO rule_matches(result_id,rule_id,role) VALUES(?,?,?)",
            [(rid, r, role(r)) for r in obs.rules],
        )
        db.execute(
            "UPDATE runs SET attempted=attempted+1,completed=completed+? WHERE run_id=?",
            (int(evidence == "verified"), run),
        )


def report(db, run):
    row = db.execute(
        """SELECT r.run_id,r.status,r.attempted,r.completed,r.effective_settings,r.error,
        c.level,c.threshold,c.crs,c.engine,c.config_hash,d.content_hash,d.dataset_id,
        d.name AS dataset_name,d.version AS dataset_version,d.source AS dataset_source
        FROM runs r JOIN configurations c USING(config_id) JOIN datasets d USING(dataset_id)
        WHERE r.run_id=?""",
        (run,),
    ).fetchone()
    if not row:
        raise ValueError("Unknown run")
    info = dict(row)
    info.update(json.loads(info.pop("effective_settings")))
    info["paired_latency"] = paired_summary(db, run)
    records = db.execute(
        """SELECT t.label,t.category,t.operation,t.source,r.outcome,r.classification,
        r.latency_ms,group_concat(m.rule_id) AS matched
        FROM results r JOIN test_cases t USING(dataset_id,case_id)
        LEFT JOIN rule_matches m USING(result_id) WHERE r.run_id=? GROUP BY r.result_id""",
        (run,),
    )
    return info | summarize(
        dict(r, rules=r["matched"].split(",") if r["matched"] else []) for r in records
    )


def _close(db, run, status, error=None):
    with db:
        summary = report(db, run)
        db.execute(
            """INSERT INTO run_metrics(run_id,tp,tn,fp,fn,invalid,detection_rate,
            false_positive_rate,evidence_completeness,latency_summary)
            VALUES(:run_id,:tp,:tn,:fp,:fn,:invalid,:detection_rate,:false_positive_rate,
            :evidence_completeness,:latency)""",
            summary | {"latency": canonical(summary["latency_ms"])},
        )
        db.execute(
            "UPDATE runs SET status=?,error=?,ended_at=CURRENT_TIMESTAMP WHERE run_id=?",
            (status, error, run),
        )
    return summary | dict(status=status, error=error)


def _selected(db, dataset):
    if dataset in ("default", "wafscope-shop"):
        return bundled()
    if not re.fullmatch(r"[1-9][0-9]{0,17}", str(dataset)):
        raise ValueError("Use default or the registered dataset ID from datasets list")
    row = db.execute("SELECT manifest,source FROM datasets WHERE dataset_id=?", (dataset,)).fetchone()
    if not row or row["source"] not in ("imported-har", "imported-access-log-get"):
        raise ValueError("Unknown or unsupported import ID")
    data = read_dataset(db, int(dataset))
    meta = json.loads(row["manifest"])
    if meta["source"] != row["source"]:
        raise ValueError("Import provenance mismatch")
    return data, meta


def evaluate(db, level, split="tuning", progress=None, *, dataset="default", latency=False):
    data, meta = _selected(db, dataset)
    cases = [c for c in data.cases if c.split == split]
    if not cases or level not in range(1, 5):
        raise ValueError("Invalid level or empty split")
    benign = [c for c in cases if c.label == "benign"]
    if latency and not benign:
        raise ValueError("Paired timing requires approved benign cases")
    config = ready(level)
    did = _dataset_id(db, data, meta)
    cid = save_config(db, config)
    with db:
        run = db.execute(
            """INSERT INTO runs(dataset_id,config_id,started_at,status,effective_settings)
            VALUES(?,?,CURRENT_TIMESTAMP,'running',?)""",
            (did, cid, canonical(dict(split=split, planned=len(cases)))),
        ).lastrowid
    try:
        failures = 0
        for index, case in enumerate(cases, 1):
            marker = uuid4().hex
            try:
                obs = measure(case, marker, config)
            except (OSError, HTTPException, ValueError) as error:
                obs = Observation(
                    "invalid", None, None, None, None, (), type(error).__name__
                )
            _record(db, run, did, case, marker, obs)
            if progress:
                progress(run, index, len(cases))
            failures = failures + 1 if obs.outcome == "invalid" else 0
            if failures >= 3:
                return _close(
                    db, run, "incomplete", "Three consecutive invalid results"
                )
        timing = None
        if latency:
            timing = measure_overhead(benign, repetitions=max(20, len(benign)),
                                      expected_config=config.rendered_hash)
        if config != ready(level):
            raise ValueError("Active configuration changed during replay")
        if timing is not None:
            save_latency_run(db, did, cid, warmup=timing["warmup"],
                             repetitions=timing["repetitions"], summary=timing | {"run_id": run})
            if not timing["valid_pairs"]:
                return _close(db, run, "incomplete", "No equivalent latency pairs")
        invalid = db.execute(
            "SELECT attempted-completed FROM runs WHERE run_id=?", (run,)
        ).fetchone()[0]
        return _close(
            db,
            run,
            "incomplete" if invalid else "completed",
            "Invalid results" if invalid else None,
        )
    except KeyboardInterrupt:
        _close(db, run, "cancelled", "Interrupted by operator")
        raise
    except Exception as error:
        _close(db, run, "failed", type(error).__name__)
        raise


def progress(run, index, total):
    if index % 25 == 0 or index in (1, total):
        print(f"Run {run} · {index}/{total}", file=sys.stderr, flush=True)


def _stop(*_):
    raise KeyboardInterrupt


def recover(db):
    """Only call with the exclusive writer lock held."""
    for row in db.execute("SELECT run_id FROM runs WHERE status='running'").fetchall():
        _close(db, row[0], "incomplete", "Previous process stopped before finalization")


@contextmanager
def writer(path):
    """All Compose replay entry points share one nonblocking lock and recovery policy."""
    if os.name != "posix":
        raise RuntimeError("Run live replays inside the Linux Compose runner")
    import fcntl

    with Path(path).resolve().with_name("writer.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        previous = signal.signal(signal.SIGTERM, _stop)
        try:
            with closing(connect(path)) as db:
                recover(db)
                yield db
        finally:
            signal.signal(signal.SIGTERM, previous)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split", choices=("tuning", "evaluation"), default="tuning")
    parser.add_argument("--report", type=int, metavar="RUN_ID")
    options = parser.parse_args()
    try:
        if options.report is None and os.environ.get("PL") not in ("1", "2", "3", "4"):
            raise ValueError("PL must be an integer from 1 to 4")
        with writer(HISTORY / "history.sqlite") as db:
            result = (
                report(db, options.report)
                if options.report is not None
                else evaluate(db, int(os.environ["PL"]), options.split, progress)
            )
            print(json.dumps(result, indent=2))
            return 0 if result["status"] == "completed" else 2
    except BlockingIOError:
        print("Another evaluation owns the history volume", file=sys.stderr)
    except KeyboardInterrupt:
        print("Evaluation cancelled", file=sys.stderr)
    except (
        ValueError,
        KeyError,
        RuntimeError,
        OSError,
        HTTPException,
        sqlite3.Error,
    ) as error:
        print(f"Evaluation failed: {error}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
