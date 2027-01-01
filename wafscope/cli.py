"""WAFScope | CLI | Unified local interface for diagnostics, datasets, runs and exports."""

import argparse
from contextlib import closing
import csv
from http.client import HTTPConnection, HTTPException
from io import StringIO
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
from typing import Any

from .compare import compare_runs
from .database import connect
from .datasets import load_dataset
from .importers import register_import
from .importers.access_log import import_access_log
from .importers.har import import_har
from .runner import AUDIT, HISTORY, bundled, evaluate, report, writer, ready

DEFAULT_DB = HISTORY / "history.sqlite"
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
CSV_FIELDS = (
    "run_id",
    "dataset_name",
    "dataset_version",
    "level",
    "case_id",
    "label",
    "category",
    "operation",
    "source",
    "http_status",
    "upstream_status",
    "outcome",
    "classification",
    "evidence_status",
    "latency_ms",
    "rules",
    "audit_ref",
)


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection in exported CSV cells."""
    if value is None:
        return ""
    text = str(value)
    stripped = re.sub(r"^[\s\x00-\x1f]+", "", text)
    if text.startswith(("\t", "\r", "\n")) or stripped.startswith(_FORMULA_PREFIXES):
        return "'" + text
    return text


def _atomic_write(output: str, text: str) -> None:
    """Publish only a fully written file, even when replacing a previous export."""
    destination = Path(output)
    fd, temp = tempfile.mkstemp(dir=destination.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, destination)
    finally:
        Path(temp).unlink(missing_ok=True)


def _level() -> int:
    value = os.environ.get("PL", "1")
    if value not in ("1", "2", "3", "4"):
        raise ValueError("PL must be an integer from 1 to 4")
    return int(value)


def _emit_json(payload: Any, output: str | None = None) -> None:
    text = json.dumps(payload, indent=2)
    if output:
        _atomic_write(output, text + "\n")
    else:
        print(text)


def _check_http_ready(port: int, path: str, expected: int) -> dict[str, Any]:
    try:
        with closing(HTTPConnection("127.0.0.1", port, timeout=1)) as conn:
            conn.request("GET", path)
            res = conn.getresponse()
            res.read()
        ok = res.status == expected
        return {"status": "ok" if ok else "error", "http_status": res.status}
    except (OSError, HTTPException) as exc:
        return {"status": "unavailable", "detail": type(exc).__name__}


def _cmd_doctor(args: argparse.Namespace) -> int:
    checks: dict[str, Any] = {}
    py_ok = sys.version_info >= (3, 12)
    checks["python"] = {
        "status": "ok" if py_ok else "error",
        "version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
    }
    try:
        db_path = Path(args.db)
        with closing(connect(db_path)) as db:
            schema_ver = db.execute("PRAGMA user_version").fetchone()[0]
            integrity = db.execute("PRAGMA integrity_check").fetchone()[0]
            db.execute("BEGIN IMMEDIATE")
            db.rollback()
        checks["database"] = {
            "status": "ok" if integrity == "ok" and schema_ver == 2 else "error",
            "path": str(db_path),
            "schema_version": schema_ver,
            "integrity": integrity,
        }
    except (sqlite3.Error, ValueError, OSError) as exc:
        checks["database"] = {"status": "error", "detail": str(exc)}

    try:
        data, meta = bundled()
        checks["dataset"] = {
            "status": "ok",
            "name": meta["name"],
            "version": meta["version"],
            "record_count": len(data.cases),
            "content_hash": data.content_hash,
        }
    except (OSError, ValueError) as exc:
        checks["dataset"] = {"status": "error", "detail": str(exc)}

    if not args.offline:
        checks["shop"] = _check_http_ready(18081, "/ready", 200)
        checks["waf_health"] = _check_http_ready(18082, "/healthz", 204)
        try:
            audit = Path(args.audit)
            if not audit.is_file() or audit.resolve() != AUDIT.resolve():
                raise ValueError("Expected the mounted lab audit file")
            with audit.open("rb") as stream:
                stream.read(1)
            checks["audit_log"] = {"status": "ok"}
            config = ready(_level())
            checks["configuration"] = {"status": "ok", "level": config.level,
                                       "rendered_hash": config.rendered_hash}
        except (OSError, ValueError, HTTPException, KeyError, RuntimeError) as exc:
            checks.setdefault("audit_log", {"status": "unavailable"})
            checks["configuration"] = {"status": "error", "detail": str(exc)}

    ok = all(item["status"] == "ok" for item in checks.values())
    _emit_json({"status": "ok" if ok else "degraded", "checks": checks})
    return 0 if ok else 2


def _cmd_datasets_list(args: argparse.Namespace) -> int:
    with closing(connect(args.db)) as db:
        rows = db.execute(
            """SELECT dataset_id, name, version, content_hash, record_count, source, created_at
            FROM datasets ORDER BY dataset_id"""
        ).fetchall()
    _emit_json([dict(r) for r in rows])
    return 0


def _cmd_datasets_validate(args: argparse.Namespace) -> int:
    manifest = (
        json.loads(Path(args.manifest).read_text(encoding="utf-8"))
        if args.manifest
        else None
    )
    dataset = load_dataset(args.dataset, manifest)
    summary = dataset.summary()
    summary["warnings"] = list(dataset.warnings)
    _emit_json(summary)
    return 0


def _cmd_datasets_import(args: argparse.Namespace) -> int:
    if bool(args.har) == bool(args.log):
        print("Specify exactly one of --har or --log", file=sys.stderr)
        return 2
    preview = import_har(args.har) if args.har else import_access_log(args.log)
    if args.dry_run:
        _emit_json(preview.summary())
        return 0
    if not args.confirm:
        print("Refusing to register without --confirm (use --dry-run to preview)", file=sys.stderr)
        return 2
    with closing(connect(args.db)) as db:
        did, manifest = register_import(
            db,
            preview,
            name=args.name,
            version=args.version,
            confirmed=True,
            label=args.label,
            category=args.category,
            operation=args.operation,
            split=args.split,
            license_id=args.license,
            reconstruct_get=args.reconstruct_get,
            provenance=args.provenance,
        )
    _emit_json({"dataset_id": did, "manifest": manifest, "preview": preview.summary()})
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    level = args.level if args.level is not None else _level()
    with writer(args.db) as db:
        result = evaluate(db, level, args.split, dataset=args.dataset, latency=args.latency)
    _emit_json(result)
    return 0 if result["status"] == "completed" else 2


def _cmd_history(args: argparse.Namespace) -> int:
    with closing(connect(args.db)) as db:
        rows = db.execute(
            """SELECT r.run_id, r.status, r.attempted, r.completed, r.started_at, r.ended_at,
            d.name AS dataset_name, d.version AS dataset_version, d.content_hash,
            c.level, c.threshold, c.config_hash
            FROM runs r
            JOIN datasets d USING(dataset_id)
            JOIN configurations c USING(config_id)
            ORDER BY r.run_id DESC"""
        ).fetchall()
    _emit_json([dict(r) for r in rows])
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    with closing(connect(args.db)) as db:
        data = report(db, args.run)
    _emit_json(data)
    return 0 if data["status"] == "completed" else 2


def _cmd_compare(args: argparse.Namespace) -> int:
    with closing(connect(args.db)) as db:
        diff = compare_runs(db, args.base, args.candidate)
    _emit_json(diff)
    if args.fail_on_regression:
        if diff["validity"]["mode"] != "comparable":
            return 2
        if diff["cases"]["new_false_positives"] or diff["cases"]["new_missed_security"]:
            return 1
    return 0


def _export_csv(db, run_id: int) -> str:
    meta = db.execute(
        """SELECT r.run_id, d.name AS dataset_name, d.version AS dataset_version, c.level
        FROM runs r JOIN datasets d USING(dataset_id) JOIN configurations c USING(config_id)
        WHERE r.run_id=?""",
        (run_id,),
    ).fetchone()
    if meta is None:
        raise ValueError("Unknown run")
    rows = db.execute(
        """SELECT r.case_id, t.label, t.category, t.operation, t.source,
        r.http_status, r.upstream_status, r.outcome, r.classification,
        r.evidence_status, r.latency_ms, r.audit_ref,
        group_concat(m.rule_id) AS matched
        FROM results r
        JOIN test_cases t USING(dataset_id, case_id)
        LEFT JOIN rule_matches m USING(result_id)
        WHERE r.run_id=?
        GROUP BY r.result_id
        ORDER BY r.case_id""",
        (run_id,),
    ).fetchall()
    buf = StringIO()
    writer = csv.writer(buf)
    writer.writerow(CSV_FIELDS)
    for row in rows:
        rules = ",".join(sorted(set(row["matched"].split(",")))) if row["matched"] else ""
        values = (
            meta["run_id"],
            meta["dataset_name"],
            meta["dataset_version"],
            meta["level"],
            row["case_id"],
            row["label"],
            row["category"],
            row["operation"],
            row["source"],
            row["http_status"],
            row["upstream_status"],
            row["outcome"],
            row["classification"],
            row["evidence_status"],
            row["latency_ms"],
            rules,
            row["audit_ref"],
        )
        writer.writerow([sanitize_csv_cell(v) for v in values])
    return buf.getvalue()


def _cmd_export(args: argparse.Namespace) -> int:
    if args.output and Path(args.output).resolve() == Path(args.db).resolve():
        raise ValueError("Choose an export path separate from the history database")
    with closing(connect(args.db)) as db:
        if args.format == "json":
            _emit_json(report(db, args.run), args.output)
        else:
            csv_text = _export_csv(db, args.run)
            if args.output:
                _atomic_write(args.output, csv_text)
            else:
                sys.stdout.write(csv_text)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="wafscope", description="WAFScope local regression CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_doc = sub.add_parser("doctor", help="Check runtime, database, dataset and lab readiness")
    p_doc.add_argument("--db", default=str(DEFAULT_DB))
    p_doc.add_argument("--audit", default=str(AUDIT))
    p_doc.add_argument("--offline", action="store_true", help="Skip loopback lab HTTP probes")
    p_doc.set_defaults(func=_cmd_doctor)

    p_ds = sub.add_parser("datasets", help="List, validate or import datasets")
    ds_sub = p_ds.add_subparsers(dest="datasets_command", required=True)

    p_ls = ds_sub.add_parser("list", help="List stored datasets")
    p_ls.add_argument("--db", default=str(DEFAULT_DB))
    p_ls.set_defaults(func=_cmd_datasets_list)

    p_val = ds_sub.add_parser("validate", help="Validate a JSONL dataset file")
    p_val.add_argument("dataset")
    p_val.add_argument("--manifest")
    p_val.set_defaults(func=_cmd_datasets_validate)

    p_imp = ds_sub.add_parser("import", help="Preview or register a sanitized HAR or Combined Log")
    p_imp.add_argument("--har")
    p_imp.add_argument("--log")
    p_imp.add_argument("--dry-run", action="store_true")
    p_imp.add_argument("--reconstruct-get", action="store_true")
    p_imp.add_argument("--confirm", action="store_true")
    p_imp.add_argument("--db", default=str(DEFAULT_DB))
    p_imp.add_argument("--name", default="imported")
    p_imp.add_argument("--version", default="1.0.0")
    p_imp.add_argument("--label", choices=("benign", "security"))
    p_imp.add_argument("--category")
    p_imp.add_argument("--operation", default="browsing")
    p_imp.add_argument("--split", choices=("tuning", "evaluation"), default="tuning")
    p_imp.add_argument("--provenance", help="Reviewed fixture reference without private details")
    p_imp.add_argument("--license", default="NOASSERTION")
    p_imp.set_defaults(func=_cmd_datasets_import)

    p_run = sub.add_parser("run", help="Replay a dataset inside the isolated local lab")
    p_run.add_argument("--dataset", default="default")
    p_run.add_argument("--latency", action="store_true", help="Measure paired benign overhead")
    p_run.add_argument("--split", choices=("tuning", "evaluation"), default="tuning")
    p_run.add_argument("--level", type=int, choices=range(1, 5))
    p_run.add_argument("--db", default=str(DEFAULT_DB))
    p_run.set_defaults(func=_cmd_run)

    p_hist = sub.add_parser("history", help="List historical runs from SQLite")
    p_hist.add_argument("--db", default=str(DEFAULT_DB))
    p_hist.set_defaults(func=_cmd_history)

    p_rep = sub.add_parser("report", help="Print a stored run report as JSON")
    p_rep.add_argument("--run", type=int, required=True)
    p_rep.add_argument("--db", default=str(DEFAULT_DB))
    p_rep.set_defaults(func=_cmd_report)

    p_cmp = sub.add_parser("compare", help="Compare two stored runs")
    p_cmp.add_argument("--base", type=int, required=True)
    p_cmp.add_argument("--candidate", type=int, required=True)
    p_cmp.add_argument("--db", default=str(DEFAULT_DB))
    p_cmp.add_argument("--fail-on-regression", action="store_true")
    p_cmp.set_defaults(func=_cmd_compare)

    p_exp = sub.add_parser("export", help="Export a run report as JSON or formula-safe CSV")
    p_exp.add_argument("--run", type=int, required=True)
    p_exp.add_argument("--format", choices=("json", "csv"), required=True)
    p_exp.add_argument("--db", default=str(DEFAULT_DB))
    p_exp.add_argument("--output")
    p_exp.set_defaults(func=_cmd_export)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (KeyboardInterrupt, BlockingIOError) as exc:
        print("Evaluation interrupted" if isinstance(exc, KeyboardInterrupt)
              else "Another evaluation owns the history volume", file=sys.stderr)
        return 2
    except (ValueError, KeyError, RuntimeError, OSError, HTTPException, sqlite3.Error, OverflowError) as exc:
        print(f"WAFScope error: {exc}", file=sys.stderr)
        return 2
