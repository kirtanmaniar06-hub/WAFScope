# Day 2 · Phase 3 · Local replay and metrics

Use Docker Compose v2 with Linux containers. From the repository root, run the following in PowerShell.

```powershell
docker compose build shop
$env:PL = "1"
docker compose up -d --wait shop waf
docker compose run --rm --no-deps runner
$env:PL = "3"
docker compose up -d --wait shop waf
docker compose run --rm --no-deps runner
docker compose run --rm --no-deps runner --report 1
docker compose down
Remove-Item Env:PL
```

On Bash replace the two assignments with `export PL=1` and `export PL=3`, and the last line with `unset PL`. All services use the image built by the first command. Use the actual run ID in place of 1 on an existing installation. Run the report command while the shop is running because the runner shares its network namespace. The report command reads stored rows without sending HTTP requests.

## What runs

The default tuning split includes 240 synthetic shop cases and 80 policy controls. The independent evaluation split is reserved for a frozen candidate. Explicitly add `--split evaluation` only when ready to evaluate it. The evaluation split has 60 shop cases and 20 controls. See the [dataset notes](../datasets/README.md) for group boundaries. The original runner uses the pinned dataset. The [unified CLI](cli.md) also accepts registered import IDs. Both use fixed local destinations.

Replay is sequential. Each request gets a fresh connection and marker on the private lab loopback. Progress is printed to stderr and the final report to stdout as JSON. A zero exit code means the run completed with verified evidence. It does not certify that the policy is acceptable. Exit 2 indicates an invalid invocation, failed startup, interruption or incomplete evaluation.

Before and after each run the runner confirms the level, engine state, CRS version and inbound threshold. Diagnostic rule 10003 logs the threshold on /ready. The WAF exposes a digest of the generated ModSecurity file, CRS setup and loaded rule files. The runner checks it during replay. The stored configuration fingerprint includes the engine, CRS, level, threshold and that digest. It does not identify the entire Docker image.

## Reading a report

- Compare `completed` (verified), `attempted` and `planned` before interpreting rates. A partial run can have complete evidence for the few cases it attempted. Only compare completed runs with identical dataset fingerprints and splits.
- `false_positive_rate` is the share of verified benign cases blocked by the WAF. Rates are fractions. A shop denial is recorded separately and counts as forwarded for inbound scoring.
- `operations` gives blocked and verified counts for each business activity. `top_fp_rules` counts each detection rule once per affected benign case, excluding evaluation and diagnostic rules. A match shows association and does not prove that removing the rule would fix the request.
- `controls` groups the inert fixtures by category. The default corpus contains no confirmed attack samples. Detection, false-negative rate and precision are null. Empty attack counts are not evidence of zero misses. The metrics tests use fabricated decisions to verify these formulas independently.
- Latency measures elapsed HTTP time through response consumption, including connection setup. It excludes audit polling and SQLite writes. Median and nearest-rank p95 combine verified blocks and forwarded requests. They do not measure incremental firewall overhead.

## Recovery and evidence

SQLite lives at /history/history.sqlite in the Compose history volume. Normal `docker compose down` retains it. **Adding -v deletes both history and audit volumes.** The history stores sanitized case snapshots, response and upstream statuses, transaction references, markers and rule IDs. Raw logs still rotate separately. A saved reference may outlive its original audit log.

Run one evaluation at a time. The Linux runner uses a volume lock. Each result and its rule IDs commit together. Socket operations have a five-second timeout and the evidence wait is three seconds. A single invalid case makes the run incomplete. Three consecutive invalid cases stop replay. A configuration change fails the run. Interrupts preserve committed rows, and the next lock holder marks abandoned runs incomplete. An initial readiness failure prevents a run from starting. Inspect `docker compose logs waf shop` and rebuild after code changes.

CRS can truncate a matched-text excerpt inside a multibyte character. The parser drops only undecodable message details.data text in memory. Raw logs remain untouched. Invalid UTF-8 elsewhere and malformed complete JSON still fail validation.

## Native tuning check

Linux with ModSecurity 3.0.14, CRS 3.3.7 and inbound threshold 5 verified 320/320 cases per level with dataset 1.0.0. These are workload-specific measurements.

| Level | Benign blocked / 240 | False-positive rate | Checkout blocked / 40 | Policy controls blocked / 80 |
|---|---:|---:|---:|---:|
| PL1 | 32 | 13.33% | 0 | 22 |
| PL2 | 32 | 13.33% | 0 | 36 |
| PL3 | 85 | 35.42% | 10 | 36 |
| PL4 | 153 | 63.75% | 17 | 80 |

At PL1 and PL2 the 32 blocks all involved method rule 911100. The workload deliberately treats these profile and cart methods as legitimate. Actual client impact depends on client policy. The checkout category includes several request shapes. The narrower Day 1 repeated JSON check remains tracked under issue 6.
