"""WAFScope | SQLite | Store reviewed datasets and configuration snapshots."""

from dataclasses import asdict
import json
from pathlib import Path
import re
import sqlite3

from .datasets import Dataset, canonical, fingerprint, freeze
from .models import Configuration


def _guards():
    # Identifiers are constants. Only snapshot creation is permitted.
    for table in ("datasets", "configurations", "test_cases", "latency_runs"):
        for action in ("UPDATE", "DELETE"):
            yield f"""CREATE TRIGGER freeze_{table}_{action} BEFORE {action} ON {table}
            BEGIN SELECT RAISE(ABORT,'immutable snapshot'); END;"""
    for action in ("UPDATE", "DELETE"):
        yield f"""CREATE TRIGGER finished_{action} BEFORE {action} ON runs
        WHEN OLD.status IN ('completed','failed','cancelled','incomplete')
        BEGIN SELECT RAISE(ABORT,'closed run'); END;"""
    for table in ("results", "run_metrics", "rule_matches"):
        for action, refs in (
            ("INSERT", ("NEW",)),
            ("DELETE", ("OLD",)),
            ("UPDATE", ("OLD", "NEW")),
        ):
            conditions = []
            for ref in refs:
                run = f"{ref}.run_id"
                if table == "rule_matches":
                    run = (
                        f"(SELECT run_id FROM results WHERE result_id={ref}.result_id)"
                    )
                conditions.append(
                    f"(SELECT status FROM runs WHERE run_id={run}) IS NOT 'running'"
                )
            yield f"""CREATE TRIGGER active_{table}_{action} BEFORE {action} ON {table}
            WHEN {" OR ".join(conditions)}
            BEGIN SELECT RAISE(ABORT,'run is not active'); END;"""


def connect(path):
    db = sqlite3.connect(path)
    try:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA recursive_triggers=ON")
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version == 0:
            schema = Path(__file__).with_name("schema.sql").read_text(encoding="utf-8")
            db.executescript(
                "\n".join(
                    [
                        "BEGIN IMMEDIATE;",
                        schema,
                        *_guards(),
                        "PRAGMA user_version=2;",
                        "COMMIT;",
                    ]
                )
            )
        elif version == 1:
            _migrate_v1_to_v2(db)
        elif version != 2:
            raise ValueError("unsupported WAFScope database version")
        # Install on new and existing v2 histories without rewriting any rows.
        db.execute("""CREATE TRIGGER IF NOT EXISTS guard_run_transition
            BEFORE UPDATE OF status ON runs
            WHEN (OLD.status='running' AND NEW.status='pending')
              OR (OLD.status='pending' AND NEW.status IN ('completed','incomplete'))
            BEGIN SELECT RAISE(ABORT,'invalid run transition'); END""")
        return db
    except Exception:
        db.close()
        raise


def _migrate_v1_to_v2(db):
    """Add immutable latency_runs table without altering existing v1 history."""
    db.executescript(
        "\n".join(
            [
                "BEGIN IMMEDIATE;",
                """CREATE TABLE IF NOT EXISTS latency_runs (
                    latency_id INTEGER PRIMARY KEY,
                    dataset_id INTEGER NOT NULL REFERENCES datasets,
                    config_id INTEGER NOT NULL REFERENCES configurations,
                    warmup INTEGER NOT NULL CHECK(warmup>=0),
                    repetitions INTEGER NOT NULL CHECK(repetitions>0),
                    valid_pairs INTEGER NOT NULL CHECK(valid_pairs>=0),
                    excluded_pairs INTEGER NOT NULL CHECK(excluded_pairs>=0),
                    summary TEXT NOT NULL CHECK(json_valid(summary)),
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                ) STRICT;""",
                """CREATE TRIGGER IF NOT EXISTS freeze_latency_runs_UPDATE BEFORE UPDATE ON latency_runs
                BEGIN SELECT RAISE(ABORT,'immutable snapshot'); END;""",
                """CREATE TRIGGER IF NOT EXISTS freeze_latency_runs_DELETE BEFORE DELETE ON latency_runs
                BEGIN SELECT RAISE(ABORT,'immutable snapshot'); END;""",
                "PRAGMA user_version=2;",
                "COMMIT;",
            ]
        )
    )


def save_dataset(db, dataset: Dataset, manifest):
    # Revalidate at the persistence boundary even for manually constructed models.
    checked = freeze(case.as_dict() for case in dataset.cases)
    checked.verify(manifest)
    with db:
        did = db.execute(
            """INSERT INTO datasets
        (name,version,content_hash,record_count,source,created_at,manifest)
        VALUES(:name,:version,:content_hash,:record_count,:source,:created_at,:manifest)""",
            manifest | {"manifest": canonical(manifest)},
        ).lastrowid
        db.executemany(
            """INSERT INTO test_cases
        (dataset_id,case_id,label,category,operation,method,path,headers,body,expected,source,split,completeness,group_id)
        VALUES(:dataset_id,:id,:label,:category,:operation,:method,:path,:headers,:body,:expected,:source,:split,:completeness,:group_id)""",
            (
                c.as_dict()
                | dict(
                    dataset_id=did, headers=canonical(dict(c.headers)), group_id=c.group
                )
                for c in checked.cases
            ),
        )
    return did


def read_dataset(db, dataset_id):
    meta = db.execute(
        "SELECT manifest FROM datasets WHERE dataset_id=?", (dataset_id,)
    ).fetchone()
    if meta is None:
        raise KeyError(dataset_id)

    def records():
        rows = db.execute(
            """SELECT case_id AS id,label,category,operation,method,path,headers,
            body,expected,source,split,completeness,group_id FROM test_cases
            WHERE dataset_id=? ORDER BY case_id""",
            (dataset_id,),
        )
        for row in rows:
            data = dict(row)
            data["headers"] = json.loads(data["headers"])
            group = data.pop("group_id")
            if group is not None:
                data["group"] = group
            yield data

    dataset = freeze(records())
    dataset.verify(json.loads(meta["manifest"]))
    return dataset


def save_config(db, config: Configuration, prior_id=None):
    if (
        type(config.level) is not int
        or not 1 <= config.level <= 4
        or type(config.threshold) is not int
        or config.threshold <= 0
        or not isinstance(config.rendered_hash, str)
        or not re.fullmatch("[0-9a-f]{64}", config.rendered_hash)
        or not isinstance(config.exclusions, tuple)
        or any(
            not isinstance(v, str) or not v.strip()
            for v in (config.engine, config.crs, *config.exclusions)
        )
    ):
        raise ValueError("invalid configuration snapshot")
    settings = asdict(config)
    with db:
        return db.execute(
            """INSERT INTO configurations
        (prior_id,level,threshold,engine,crs,exclusions,rendered_hash,config_hash)
        VALUES(:prior_id,:level,:threshold,:engine,:crs,:exclusions,:rendered_hash,:config_hash)""",
            settings
            | dict(
                prior_id=prior_id,
                config_hash=fingerprint(settings),
                exclusions=canonical(config.exclusions),
            ),
        ).lastrowid
