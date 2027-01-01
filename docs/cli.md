# Day 2 · Phase 6 · Unified CLI and exports

Run the unified CLI using Python 3.12+ with zero extra dependencies (`argparse`, standard library only). All execution stays strictly inside the isolated local Docker lab; arbitrary external targets are never accepted.

## Commands

```sh
python -m wafscope doctor [--db PATH] [--offline]
python -m wafscope datasets list [--db PATH]
python -m wafscope datasets validate datasets/default.jsonl --manifest datasets/manifest.json
python -m wafscope datasets import --har FILE --dry-run
python -m wafscope datasets import --log FILE --dry-run
python -m wafscope run --dataset default --split tuning --level 1 --latency
python -m wafscope history [--db PATH]
python -m wafscope report --run RUN_ID [--db PATH]
python -m wafscope compare --base RUN_ID --candidate RUN_ID [--fail-on-regression]
python -m wafscope export --run RUN_ID --format json [--output FILE]
python -m wafscope export --run RUN_ID --format csv [--output FILE]
```

## Run and compare in Docker

Run from the repository root using Docker Compose v2 with Linux containers. Both PowerShell and Bash accept these commands. Start with PL1 by setting `$env:PL = "1"` in PowerShell or `export PL=1` in Bash.

```sh
docker compose build shop
docker compose up -d --wait shop waf
docker compose run --rm --no-deps --entrypoint python runner -m wafscope doctor
docker compose run --rm --no-deps --entrypoint python runner -m wafscope run --latency
```

The doctor command creates a missing history database, migrates schema v1 and checks SQLite integrity and write access. It also reads the audit file and verifies the active level, threshold and configuration fingerprint through the WAF. Use `--offline` with a writable `--db` path for a local database and dataset check only.

Change PL to 2, then 3, using the same shell syntax. Repeat the last three commands after each change. Use the actual run IDs from history in place of 1 and 3 below. The runner shares the shop's private network, so keep the shop running for these commands.

```sh
docker compose run --rm --no-deps --entrypoint python runner -m wafscope history
docker compose run --rm --no-deps --entrypoint python runner -m wafscope compare --base 1 --candidate 3
docker compose run --rm --no-deps -T --entrypoint python runner -m wafscope export --run 3 --format json > run3.json
docker compose run --rm --no-deps -T --entrypoint python runner -m wafscope export --run 3 --format csv > run3.csv
```

JSON contains the summary and stored paired timings. CSV has one row per case with matched rule IDs. Treat these files as private. Windows PowerShell 5.1 redirects text as UTF-16 by default. For UTF-8 use PowerShell 7 or pipe the output to `Set-Content -Encoding utf8 run3.csv`.

### What the timing means

`--latency` adds five warm-up pairs and one measured pair per benign case in the selected split, cycling through small sets to reach 20 pairs. The two requests alternate order. Both listeners must report the expected configuration. The baseline must identify itself, and both successful responses must confirm the requested path and byte count. Excluded pairs are counted by reason. Zero valid pairs leaves the run incomplete. Timing requests are separate from the scored replay.

The JSON field `paired_latency.median_paired_overhead_ms` is the median of protected time minus baseline time for each valid pair. The ordinary `latency_ms` field measures whole responses. Paired results are stored against the original run ID, dataset and configuration. An unmeasured run has a null paired summary. Compare the populations and exclusion counts before interpreting a timing difference, since stricter configurations can block more of the measured cases.

## Import a reviewed local sample

Use a dedicated directory named `samples` in the repository root. Only place approved, de-identified samples in it. The commands mount that directory read-only. In Bash and PowerShell, `${PWD}` resolves to your working directory. On Linux, the container user (UID 10001) needs read access to these specific files.

```sh
docker compose run --rm --no-deps -v "${PWD}/samples:/inputs:ro" --entrypoint python runner -m wafscope datasets import --har /inputs/cart.har --dry-run
docker compose run --rm --no-deps -v "${PWD}/samples:/inputs:ro" --entrypoint python runner -m wafscope datasets import --har /inputs/cart.har --confirm --name cart-sample --label benign --operation cart
docker compose run --rm --no-deps --entrypoint python runner -m wafscope datasets list
```

Check rejected, duplicate and partial counts before confirming. Confirmation applies one label and operation to all accepted cases. Split mixed files before registration. Use a new name or version for a changed file. Use the returned numeric dataset ID instead of 2 in this example.

```sh
docker compose run --rm --no-deps --entrypoint python runner -m wafscope run --dataset 2 --latency
```

For a Combined Log containing only reviewed benign GETs, preview and explicitly authorize reconstruction. The replay uses the sanitized path and query with lab headers. It cannot reproduce original client headers or bodies. Separate other methods first or supply a complete HAR.

```sh
docker compose run --rm --no-deps -v "${PWD}/samples:/inputs:ro" --entrypoint python runner -m wafscope datasets import --log /inputs/catalog.log --dry-run
docker compose run --rm --no-deps -v "${PWD}/samples:/inputs:ro" --entrypoint python runner -m wafscope datasets import --log /inputs/catalog.log --confirm --name catalog-sample --label benign --reconstruct-get
```

Run the returned dataset ID as above. See [import policy](imports.md) for privacy limits. To stop and retain history, use `docker compose down`. Only use `docker compose down -v` when intentionally deleting both history and audit volumes.

### Troubleshooting

- For a level mismatch, check PL in your current shell and recreate the WAF with `docker compose up -d --wait shop waf`.
- If another evaluation owns the volume, wait for it. Both replay entry points share a lock. The next writer marks any abandoned job incomplete.
- If the import ID is unknown, check `datasets list` in the same Compose project. Use `default` for the bundled set.
- If doctor fails, inspect `docker compose logs waf shop`. Check the history and audit mounts. Never publish raw audit records.

## Exit codes

| Code | Meaning |
|---:|---|
| `0` | Command succeeded and all applicable checks passed. |
| `1` | Completed execution with a defined regression (`compare --fail-on-regression` saw newly introduced false positives or newly missed security cases). |
| `2` | Invalid input, missing/incompatible evidence, unavailable dependency, or infrastructure error. |

## Safety of exports

For `--output`, both formats use a temporary file in the destination directory
and replace the destination only after a successful flush. Shell redirection
opens the file before the CLI starts. Use a new filename for redirected output.
CSV cells are checked for formula prefixes after leading spaces and control
characters. Keep the output separate from the history database.

- JSON exports emit run metadata, metrics, breakdowns and top false-positive rule IDs.
- CSV exports neutralize spreadsheet formula injection by prefixing values starting with `=`, `+`, `-`, `@`, `\t`, or `\r` with `'`.
- Raw imported request bodies and headers are omitted from CSV exports.

## Known Day 2 limitations

- **Issue #6 remains open and documented:** PL4 still blocks benign JSON checkout requests with rules `920273` and `949110`.
- **Attack-corpus coverage:** `wafscope-shop` 1.0.0 contains synthetic benign journeys and inert `policy-controls-v1` fixtures only. `detection_rate`, `false_negative_rate`, and `precision` remain `None` until authorized, reviewed defensive fixtures are onboarded.
