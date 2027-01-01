# Day 2 · Phase 6 · Unified CLI and exports

Run the unified CLI using Python 3.12+ with zero extra dependencies (`argparse`, standard library only). All execution stays strictly inside the isolated local Docker lab; arbitrary external targets are never accepted.

## Commands

```sh
python -m wafscope doctor [--db PATH] [--offline]
python -m wafscope datasets list [--db PATH]
python -m wafscope datasets validate datasets/default.jsonl --manifest datasets/manifest.json
python -m wafscope datasets import --har FILE --dry-run
python -m wafscope datasets import --log FILE --dry-run
python -m wafscope run --dataset default --split tuning --level 1
python -m wafscope history [--db PATH]
python -m wafscope report --run RUN_ID [--db PATH]
python -m wafscope compare --base RUN_ID --candidate RUN_ID [--fail-on-regression]
python -m wafscope export --run RUN_ID --format json [--output FILE]
python -m wafscope export --run RUN_ID --format csv [--output FILE]
```

## Docker Compose usage

Run inside the isolated lab container (no Docker socket is mounted):

```powershell
docker compose up -d --wait shop waf
docker compose run --rm --no-deps --entrypoint python runner -m wafscope doctor
docker compose run --rm --no-deps --entrypoint python runner -m wafscope run --dataset default --split tuning --level 1
docker compose run --rm --no-deps --entrypoint python runner -m wafscope history
docker compose run --rm --no-deps --entrypoint python runner -m wafscope compare --base 1 --candidate 2
docker compose run --rm --no-deps --entrypoint python runner -m wafscope export --run 1 --format csv --output /history/run1.csv
docker compose down
```

On Linux/macOS use the exact same commands. Normal `docker compose down` preserves the `/history` volume; `docker compose down -v` deletes both history and audit volumes.

## Exit codes

| Code | Meaning |
|---:|---|
| `0` | Command succeeded and all applicable checks passed. |
| `1` | Completed execution with a defined regression (`compare --fail-on-regression` saw newly introduced false positives or newly missed security cases). |
| `2` | Invalid input, missing/incompatible evidence, unavailable dependency, or infrastructure error. |

## Safety of exports

- JSON exports emit run metadata, metrics, breakdowns, and rule IDs without raw customer credentials.
- CSV exports neutralize spreadsheet formula injection by prefixing values starting with `=`, `+`, `-`, `@`, `\t`, or `\r` with `'`.
- Raw imported request bodies and headers are omitted from CSV exports.

## Known Day 2 limitations

- **Issue #6 remains open and documented:** PL4 still blocks benign JSON checkout requests with rules `920273` and `949110`.
- **Attack-corpus coverage:** `wafscope-shop` 1.0.0 contains synthetic benign journeys and inert `policy-controls-v1` fixtures only. `detection_rate`, `false_negative_rate`, and `precision` remain `None` until authorized, reviewed defensive fixtures are onboarded.
