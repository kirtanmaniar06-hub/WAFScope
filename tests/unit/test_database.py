"""WAFScope | Storage tests | Verify snapshots and run relationships."""

import json
from dataclasses import replace
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from tests.unit.test_datasets import sample
from wafscope.database import connect, save_dataset, save_config, read_dataset
from wafscope.datasets import load_dataset
from wafscope.models import Configuration


class StorageTests(TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.path = self.root / "history.sqlite"
        self.db = connect(self.path)
        self.addCleanup(self.db.close)
        source = self.root / "test.jsonl"
        source.write_text(json.dumps(sample()) + "\n", encoding="utf-8")
        self.ds = load_dataset(source)
        self.meta = self.ds.manifest("shop", "1", "Synthetic", "CC0-1.0")
        self.did = save_dataset(self.db, self.ds, self.meta)
        self.config = Configuration(
            level=1, threshold=5, engine="3.0.14", crs="3.3.7", rendered_hash="a" * 64
        )
        self.cid = save_config(self.db, self.config)

    def test_reopen(self):
        self.db.close()
        db = connect(self.path)
        self.addCleanup(db.close)
        self.assertEqual(read_dataset(db, self.did), self.ds)
        self.assertEqual(db.execute("PRAGMA foreign_keys").fetchone()[0], 1)
        self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 2)
        self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0], "ok")

    def test_frozen_snapshots(self):
        for table in ("datasets", "configurations", "test_cases"):
            for query in (f"DELETE FROM {table}", f"UPDATE {table} SET rowid=rowid"):
                with self.subTest(query=query), self.assertRaises(
                    sqlite3.IntegrityError
                ):
                    self.db.execute(query)
        with self.assertRaises(sqlite3.IntegrityError):
            save_dataset(self.db, self.ds, self.meta)

    def test_failed_insert_rolls_back(self):
        self.db.execute(
            "CREATE TRIGGER fail BEFORE INSERT ON test_cases BEGIN SELECT RAISE(ABORT,'test'); END"
        )
        with self.assertRaises(sqlite3.IntegrityError):
            save_dataset(self.db, self.ds, self.meta | {"version": "2"})
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM datasets").fetchone()[0], 1
        )

    def test_single_active_and_valid_fk(self):
        sql = "INSERT INTO runs(dataset_id,config_id,status) VALUES(?,?,'running')"
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute(sql, (999, self.cid))
        self.db.execute(sql, (self.did, self.cid))
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute(sql, (self.did, self.cid))

    def test_config_validation(self):
        for change in (
            dict(level=0),
            dict(threshold=-1),
            dict(rendered_hash="invalid"),
        ):
            with self.assertRaises(ValueError):
                save_config(self.db, replace(self.config, **change))

    def test_detect_altered_manifest(self):
        with self.assertRaises(ValueError):
            save_dataset(self.db, self.ds, self.meta | {"content_hash": "b" * 64})

    def test_history_links_and_freezes_results(self):
        other = save_dataset(self.db, self.ds, self.meta | {"version": "2"})
        run = self.db.execute(
            "INSERT INTO runs(dataset_id,config_id,status) VALUES(?,?,'running')",
            (self.did, self.cid),
        ).lastrowid
        insert = """INSERT INTO results(run_id,dataset_id,case_id,marker,outcome,evidence_status)
                  VALUES(?,?,'BEN-001',?,'allowed','verified')"""
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute(insert, (run, other, "wrong"))
        result = self.db.execute(insert, (run, self.did, "ok")).lastrowid
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute(insert, (run, self.did, "duplicate"))
        self.db.execute(
            "INSERT INTO rule_matches(result_id,rule_id,role) VALUES(?,'10002','control')",
            (result,),
        )
        self.db.execute(
            "INSERT INTO run_metrics(run_id,tp,tn,fp,fn,invalid) VALUES(?,0,1,0,0,0)",
            (run,),
        )
        self.db.execute(
            "UPDATE runs SET status='completed',attempted=1,completed=1 WHERE run_id=?",
            (run,),
        )
        for table in ("results", "runs", "rule_matches", "run_metrics"):
            with self.subTest(table=table), self.assertRaises(sqlite3.IntegrityError):
                self.db.execute(f"DELETE FROM {table}")

    def test_different_configuration_hash_and_lineage(self):
        new = save_config(self.db, replace(self.config, level=3), prior_id=self.cid)
        rows = self.db.execute(
            "SELECT config_id,prior_id,config_hash FROM configurations ORDER BY config_id"
        ).fetchall()
        self.assertEqual((rows[1][0], rows[1][1]), (new, self.cid))
        self.assertNotEqual(rows[0][2], rows[1][2])

    def test_future_schema_is_not_overwritten(self):
        self.db.execute("PRAGMA user_version=3")
        with self.assertRaisesRegex(ValueError, "version"):
            connect(self.path)
        self.assertEqual(self.db.execute("PRAGMA user_version").fetchone()[0], 3)

    def test_v1_migrates_to_v2_preserving_history(self):
        import sqlite3 as raw_sqlite

        v1_path = self.root / "v1.sqlite"
        schema_text = (
            Path(__file__).resolve().parents[2] / "wafscope" / "schema.sql"
        ).read_text(encoding="utf-8")
        v1_schema = schema_text.split("CREATE TABLE latency_runs")[0]
        raw = raw_sqlite.connect(v1_path)
        raw.executescript(f"BEGIN IMMEDIATE;\n{v1_schema}\nPRAGMA user_version=1;\nCOMMIT;")
        raw.execute(
            """INSERT INTO datasets(name,version,content_hash,record_count,source,created_at,manifest)
            VALUES('shop','1',?,1,'synthetic','2027-01-01T00:00:00+00:00','{}')""",
            ("a" * 64,),
        )
        raw.commit()
        raw.close()

        migrated = connect(v1_path)
        self.addCleanup(migrated.close)
        self.assertEqual(migrated.execute("PRAGMA user_version").fetchone()[0], 2)
        self.assertEqual(
            migrated.execute("SELECT name FROM datasets").fetchone()[0], "shop"
        )
        self.assertEqual(
            migrated.execute("SELECT count(*) FROM latency_runs").fetchone()[0], 0
        )
        self.assertEqual(migrated.execute("PRAGMA integrity_check").fetchone()[0], "ok")

    def test_reopen_after_bulk_import(self):
        from wafscope.datasets import freeze

        batch = freeze(
            sample(
                id=f"case-{n}",
                path=f"/checkout?item={n}",
                group=f"order-{n}",
                split="evaluation" if n % 5 == 0 else "tuning",
            )
            for n in range(400)
        )
        saved = save_dataset(
            self.db, batch, batch.manifest("batch", "1", "Synthetic", "CC0-1.0")
        )
        db = connect(self.path)
        self.addCleanup(db.close)
        self.assertEqual(read_dataset(db, saved), batch)
        self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
