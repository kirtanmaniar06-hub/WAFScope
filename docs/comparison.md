# Day 2 · Phase 4 · Run comparison and latency overhead

This phase adds immutable historical run comparison (`wafscope.compare`) and controlled paired WAF latency overhead measurement (`wafscope.latency`). All checks remain inside the isolated local Docker lab.

## Compare two stored runs

`compare_runs(db, base_run_id, candidate_run_id)` reads only immutable snapshots from SQLite (`runs`, `datasets`, `configurations`, `results`, `test_cases`, and `rule_matches`). It never reconstructs historical settings from active runtime files.

What it returns:

- **`base` / `candidate`:** run ID, status, dataset name/version/hash, split, config hash, rendered hash, paranoia level, inbound threshold, engine, CRS version, exclusions, and attempted/completed/planned counts.
- **`validity`:** marks the comparison `comparable` only when dataset hash, dataset name/version, split, completed status, complete verified evidence, configuration snapshots, and eligible request sets all match. Otherwise `mode` is `descriptive` with explicit `reasons`. Do not attribute changes to a configuration when `mode` is `descriptive`.
- **`config_diff`:** structured list of `{setting, previous, new, change_type}` covering `level`, `threshold`, `engine`, `crs`, `exclusions`, `rendered_hash`, and `config_hash`.
- **`metric_deltas`:** rate metrics report both fraction `delta` (`new - previous`, matching `wafscope.metrics`) and percentage-point `delta_pp` (`delta * 100`). Unavailable metrics stay `None` and are never converted to zero.
- **`cases`:** request-level transitions keyed by `case_id`, including `allowed_to_blocked`, `blocked_to_allowed`, `new_false_positives` (`TN -> FP`), `resolved_false_positives` (`FP -> TN`), `new_missed_security` (`TP -> FN`), `new_detected_security` (`FN -> TP`), `policy_controls_changed` (kept separate from labeled security cases), `unchanged`, `invalid`, `unmatched_base`, and `unmatched_candidate`. Aggregate stability never hides swapped individual outcomes.
- **`operations`:** benign traffic impact by business operation (`previous_blocked`, `previous_verified`, `previous_rate`, `new_blocked`, `new_verified`, `new_rate`, `blocked_delta`, `rate_delta`, `rate_delta_pp`). No financial losses or severity scores are invented.
- **`policy_controls`:** per-category agreement comparison for `policy-controls-v1`, separate from attack detection metrics.
- **`rules`:** distinct affected benign case counts for detection rules (`added`, `removed`, `increased`, `decreased`, `unchanged`).

F1 uses `2 TP / (2 TP + FP + FN)`. With no labelled positive examples,
F1, precision and detection rate stay unavailable. The baseline and protected
listeners must identify themselves with the corresponding X-Lab-Mode value.

## Measure paired WAF latency overhead

`firewall.py` adds a loopback-only baseline NGINX server on `127.0.0.1:18083` with `modsecurity off;` proxying to the same local shop (`127.0.0.1:18081`). Protected traffic continues to use `127.0.0.1:18080` (`modsecurity on;`).

Methodology in `wafscope.latency`:

1. Accept only approved benign cases (`label == "benign"` and `source != "policy-controls-v1"`). External targets are rejected.
2. Run sequential warm-up pairs (discarded).
3. Alternate request order on every round: `(baseline, protected)` on even rounds, `(protected, baseline)` on odd rounds.
4. Time each fresh HTTP exchange through response consumption with `time.perf_counter_ns()`.
5. Exclude any pair where either request has a transport error, the protected request is blocked (`403` without `X-Shop: reached`), statuses differ, `X-Shop` is not reached, `X-Shop-Target` differs, or `X-Shop-Bytes` differs. Record counts per exclusion reason.
6. Preserve negative paired differences (`protected_ms - baseline_ms < 0`) caused by scheduling jitter.
7. Report `baseline_median_ms`, `protected_median_ms`, `baseline_p95_ms`, `protected_p95_ms`, `median_paired_overhead_ms`, `valid_pairs`, `excluded_pairs`, and `excluded_reasons`.

Limitations:

- Sequential single-client loopback latency does not measure concurrent production throughput.
- Negative paired differences are normal measurement noise and are kept un-clamped.
- Blocked or non-equivalent responses are never paired with completed shop requests.

## Database migration (schema v1 to v2)

Opening an existing v1 SQLite database with `wafscope.database.connect()` migrates it in a single transaction to `PRAGMA user_version = 2` by adding the append-only `latency_runs` table and its `UPDATE`/`DELETE` immutability triggers. Existing v1 datasets, configurations, runs, results, rule matches, and metrics remain intact. Databases with a higher schema version are rejected without modification.

## Run tests

From the repository root on Windows PowerShell or Linux/macOS:

```sh
python -m unittest tests.unit.test_compare tests.unit.test_latency tests.unit.test_database -v
python -m unittest -v
```
