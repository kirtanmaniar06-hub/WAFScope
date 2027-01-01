# Day 2 · Phase 1 · Evidence and storage

This package validates synthetic cases and stores versioned inputs. It sends no HTTP requests. The Day 1 smoke and integration programs still use only the local lab. Both now import the same audit reader and decision logic. Issue #6 remains open.

## Try one record locally

Use Python 3.12 from the repository root. Save the following single line as `shop.jsonl` in UTF-8. Each line must contain one JSON object.

```json
{"id":"BEN-001","label":"benign","category":"checkout","operation":"checkout","method":"POST","path":"/checkout","headers":{"Content-Type":"application/json"},"body":"{\"item\":4}","expected":"allowed","source":"synthetic-shop","split":"evaluation","completeness":"complete"}
```

Run this in a Python shell. Choose a fresh SQLite filename or increment the version for a new dataset revision.

```python
from contextlib import closing
from wafscope.datasets import load_dataset
from wafscope.database import connect, read_dataset, save_dataset

cases = load_dataset("shop.jsonl")
print(cases.warnings)
manifest = cases.manifest("shop", "1", "Synthetic example", "CC0-1.0")
print(manifest)
with closing(connect("history.sqlite")) as db:
    key = save_dataset(db, cases, manifest)
    print(read_dataset(db, key) == cases)
```

Expect an empty warning tuple, a manifest with one evaluation case, and `True`. The manifest is stored in SQLite. To verify an existing dataset, pass its previously saved manifest dictionary as the second argument to `load_dataset`. Generating a fresh manifest on every load cannot detect changes to a previous version.

## Input contract

- Use reviewed, synthetic records. Preserve request bodies as strings and use an empty string for no body. All fields in the example are required. An optional `group` identifier keeps related cases together. IDs, source references and operation names use up to 128 ASCII letters, digits, dots, hyphens or underscores and start with a letter or digit.
- Pair `benign` with `allowed` and one of browsing, search, authentication, cart, checkout, reviews, profile or internationalisation. Pair `security` with `blocked` and one of sqli, xss, path_traversal, command_injection or ssrf. These are labels for planned coverage. This phase supplies no production corpus.
- Only `complete` cases are eligible. Use `tuning` or `evaluation`. The target is 320 tuning and 80 held-out cases in the future 400-case corpus. Smaller batches are valid. Assign related cases the same group. Exact duplicates across splits or labels fail validation. Same-split duplicates produce warnings for review. Duplicate IDs always fail.
- Use an ASCII path beginning with one slash, up to 8,192 characters. Percent-encode Unicode. Host, destination, framing and correlation headers are controlled by the lab. Only Accept, Accept-Language and Content-Type are accepted. Methods are GET, HEAD, OPTIONS, POST, PUT, PATCH and DELETE. The latter four can carry UTF-8 JSON or URL-encoded form bodies up to 1 MiB.
- The file limit is 32 MiB and 10,000 records. Invalid records stop the load. The validator rejects common credential keys and external redirect fields. It cannot identify every secret in free text or metadata. Do not feed it raw customer exports. Future importers must redact sensitive content before validation and preview.
- The SHA-256 fingerprint covers the canonical case list sorted by ID, including provenance references, split and exact body strings. It ignores JSONL line order, outer JSON spacing and header name casing. Manifest metadata such as creation time is separate. A fingerprint checks content equality, not authorship or licensing.

## Storage and verification

Use `wafscope.database.connect` to initialise schema version 1, enable foreign keys and install the write guards. Dataset and configuration snapshots are append-only. Each save owns a transaction. Use `save_config` with a Configuration containing the measured engine and CRS versions, level, threshold, reviewed exclusion identifiers and the SHA-256 digest of the rendered configuration. Supply a prior ID for a revision. This records settings without applying exclusions.

The schema reserves runs, results, rule matches and metrics for the later runner. Only one run may be running. A case must belong to that run's dataset. Each case has at most one final result per run. Write results and summaries before closing a run. Closed runs are read-only through the application connection. Rates are fractions or NULL when undefined.

The SQLite file persists at the caller's chosen path. Use a private local directory and close connections explicitly. The Docker image includes the package and SQL schema. No running service creates a database or mounts a new database volume in this phase. That connection belongs to the future runner.

Run `python -m unittest tests.unit.test_datasets tests.unit.test_database -v` for the new tests and `python -m unittest -v` for the full suite. The existing Ubuntu CI job enables live Docker checks.
