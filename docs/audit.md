# WAFScope · Day 1 audit

Baseline b03b2808921074c39d5b10909f1fe3788fa0e73f on main. Local review only. The GitHub head and local source tree matched before changes. All 88 original tests were collected. 85 passed, 3 required Docker.

## Findings before changes

| Requirement | Status | Source and existing test evidence | Risk | Action |
|---|---|---|---|---|
| Private runtime | Defective | firewall.py start, tests/test_all_phases.py Phase1FirewallConfiguration only creates a fresh runtime | An existing 0755 directory was accepted | Reject shared, foreign or linked directories without chmod |
| Startup rollback | Defective | firewall.py start, test_missing_crs_rules_fails_before_nginx_exec only covers missing rules | An existing crs file raised FileExistsError after audit rotation and a cwd change | Check conflicts first, restore cwd, files and logs on handled failures |
| Configuration validation | Missing | firewall.py start, test_generates_modsecurity_and_nginx_config_for_valid_level mocks exec | Invalid config discovered after rotation | Validate with the selected NGINX executable and prefix |
| SQL and script detection | Missing | tests/smoke/smoke.py CASES, test_no_claim_of_sqli_or_xss_dataset_in_current_smoke_controls | No class-specific evidence | Add fixed, inert syntax controls in the isolated integration suite |
| Backend agreement | Partial | tests/unit/test_smoke.py Decisions, integration T5 | Contradictory upstream and blocking evidence can be mislabeled | Reject conflicts, compare actual audit and response markers |
| Request targets | Partial | tests/integration/test_firewall.py T1–T3, test_evidence_and_bytes | Encoded and repeated separators not checked end to end | Compare audit URI and shop receipt on fixed local paths |
| Body framing | Partial | shop.py read_body, Phase1ShopRequestBodyBoundaries in tests/test_all_phases.py | Trailer validation checks only for a colon, extensions accept arbitrary text | Restrict unsupported syntax, preserve size and duplicate checks |
| Recovery | Missing | compose.yaml, Phase3LiveCompose only checks configuration, build and PL1 smoke | No proof of recovery or audit continuity | Add isolated opt-in restart checks |
| Retention | Partial | firewall.py rotate_audit, test_bounded_history, test_corrupt_complete_line_fails | Failed startup may replace useful evidence, malformed rows must never pass | Preserve both logs on startup errors and test malformed structure |
| Container isolation | Implemented | compose.yaml, Phase3DeploymentConfiguration | Static checks cannot prove runtime confinement | Retain loopback, non-root, no published ports and read-only smoke mount |
| Dependency reproducibility | Partial | Dockerfile, test_dockerfile_exists_and_defines_image | Floating image, packages and action tags | Record actual versions, evaluate maintained image separately |
| Performance | Missing | integration T3 counts successes only | No repeatable timing or resource data | Add a bounded optional benchmark |
| CI | Partial | .github/workflows/lab.yml, test_ci_runs_windows_unit_and_ubuntu_docker_jobs | Different host interpreter defaults, live tests share image tag | Align Python and isolate Compose jobs |
| PL4 JSON | Implemented tracking, unresolved finding | docs/retest.md, integration T4 and CI issue 6 step | Valid synthetic checkout refused | Reproduce without changing the expected outcome |

## 1. Confirmed defects and changes

- An owned but shared 0755 runtime passed the old startup check. A conflicting file could then cause rotation before startup failed. The new POSIX check requires an owned 0700 directory, rejects linked runtime directories and refuses conflicting files. It leaves unrelated permissions alone.
- The launcher checks the installed CRS setup and runs the selected NGINX executable with `-t`, the same prefix and the same config as startup. A deliberately invalid directive failed in native NGINX. Both audit generations survived. Configuration writes, validation errors, timeouts, rotation failures and failed exec calls have rollback tests. A failed probe may leave an empty private runtime directory and NGINX temporary directories.
- Killing only the native master left a worker on the original sockets. The first restart failed after config validation and smoke could not find its marker. The new loopback bind check caught the conflict before rotation in the repeat test. The current audit log stayed byte-identical. After stopping that test worker, startup and smoke succeeded.
- The shop previously accepted empty extensions, malformed trailer names and framing fields in trailers. Direct parser tests demonstrated this. Chunk metadata now accepts token names with optional token values and ASCII trailers with valid field names. It rejects quoted extensions, whitespace around extension separators, framing trailers and folded lines. This is a deliberately narrow lab parser. The existing 1 MiB decoded body, 4,096 data chunk, 31 trailer and 1,024 byte framing line limits remain.
- A response with both shop receipt and blocking rule 949110 previously counted as shop-denied. It now counts as invalid. Missing or malformed classification fields also produce invalid outcomes. A partial final audit line waits for completion. Corrupt complete lines raise a visible error, including invalid transaction or header structure. The reader never counts unreadable evidence as a pass. It does not repair corrupt logs.

## 2. New coverage

Added 12 POSIX startup tests, three integrity tests and one opt-in Compose recovery test. The latter creates a unique project and image tag, runs smoke, terminates its own WAF, restarts it, then stops and starts the two test services. Each cycle checks health, compares the archived bytes by digest, verifies an empty current log and repeats smoke. Recovery requires an explicit start. The Compose file has no automatic restart policy.

The integration runner now compares NGINX upstream status, shop response, a digest of the request target received by the shop, and the matching WAF audit record. T6 uses two inert constant SQL expressions and two non-executable script elements. T7 checks five targets. These checks run in addition to the Python test count.

## 3. Preservation

All 88 baseline tests remain. Updated mocks supply the new receipt headers and isolate startup validation inside a temporary directory. The original ten smoke cases, café canary, T1–T5 checks and PL4 failure assertion remain. No CRS rules, thresholds or exclusions changed. README and historical retest notes are unchanged.

## 4. Open findings

**Issue 6 remains open.** The same synthetic JSON order with an item number and delivery note was accepted 30/30 times at each of PL1–PL3 and blocked 30/30 times at PL4. The shop accepts opaque bodies, so legitimacy here means valid JSON consistent with this fixture. No production checkout schema was verified.

The audit names REQUEST_BODY. In the installed REQUEST-920-PROTOCOL-ENFORCEMENT.conf, rule 920273 validates a strict byte range after decoding. Ordinary JSON punctuation including braces and double quotes falls outside it. Rule 949110 enforces the accumulated inbound score. There is no explicit JSON body processor selection in the lab config. First test structured JSON processing, invalid JSON handling and field inspection on the selected release build. Do not change valid client JSON merely to pass this check. Consider a narrowly scoped exception only after reviewing the exact endpoint, method, media type and matched variable. Skipping a raw body check could hide unwanted content. Require regression evidence and review before accepting a change.

**Additional benign controls blocked at PL3 and PL4.** The repeated query with a space triggered 921180 and the encoded café path triggered 920272. PL4 also reported 920273 for the query. T7 records current behavior. A passing regression check can still represent a false positive. Validate whether repeated parameters are expected for the client before tuning.

## 5. Coverage limits

Docker Engine, its socket and the Windows runner were unavailable. The Docker build, in-image binary paths, UID and volume behavior, health ordering, restart test and revised Actions workflow remain unverified. No clean-machine install or vulnerability scan was performed. Native results cannot validate those items. This review covers the existing Day 1 implementation. It does not assess future imports, a dashboard or a complete labeled corpus.

## 6. Files

| Paths | Change |
|---|---|
| firewall.py, shop.py | Preflight, rollback, evidence and body framing |
| tests/smoke/smoke.py, tests/integration/test_firewall.py | Evidence validation, T6 and T7 |
| tests/test_all_phases.py, tests/unit/test_fidelity.py | Updated fixtures and isolated recovery check |
| tests/unit/test_startup.py, tests/unit/test_integrity.py | New isolated tests |
| tests/performance.py | Optional local benchmark |
| Dockerfile, compose.yaml, .github/workflows/lab.yml | Pin the base and actions, isolate image tags, log package revisions and use Python 3.12 on both hosts |
| docs/audit.md | Audit and reproduction notes |

## 7. Commands

From the repository root, the local checks used Python 3.12.16 and the standalone Compose v2.39.4 binary.

```sh
python -m unittest tests.unit.test_startup tests.unit.test_integrity -v
python -m unittest -v
/tmp/dcompose config -q
git diff --check
```

For the native runs the Debian packages were extracted to a private prefix. The following Bash commands show the equivalent setup with a fresh working directory and unused loopback ports. Set ROOT to the extracted Debian tree, or / for the same packages installed system-wide. Use a non-root account. Run the benchmark only at PL1. Repeat the two test commands at each level with a matching firewall. Stop the test processes before changing levels.

```sh
export PYTHONPATH="$PWD"
export ROOT="${ROOT:-/}"
export LD_LIBRARY_PATH="$ROOT/usr/lib/x86_64-linux-gnu"
cd "$(mktemp -d)"
python "$PYTHONPATH/shop.py" 2>shop.log & shop=$!
PL=1
python "$PYTHONPATH/firewall.py" --root "$ROOT" --runtime "$PWD/temp files" --level "$PL" 2>waf.log & waf=$!
# Wait for the NGINX worker to start.
python -m tests.smoke.smoke --level "$PL" --audit "$PWD/audit.json"
python -m tests.integration.test_firewall --level "$PL" --audit "$PWD/audit.json"
if [ "$PL" = 1 ]; then
  python -m tests.performance --audit "$PWD/audit.json" --pids "$shop" "$waf" $(pgrep -P "$waf")
fi
kill "$waf" "$shop"
```

On a Docker host, use these separate verification commands. The live test creates its own disposable projects. It removes their containers and volumes during cleanup. The generated test image tags may remain.

```sh
docker compose config -q
WAFSCOPE_RUN_LIVE=1 python -m unittest -v
```

PowerShell equivalent for the live suite when Linux containers are available

```powershell
$env:WAFSCOPE_RUN_LIVE = "1"
try { python -m unittest -v } finally { Remove-Item Env:WAFSCOPE_RUN_LIVE }
```

## 8. Results

Linux native stack used NGINX 1.26.3, ModSecurity 3.0.14, connector 1.0.3 and CRS 3.3.7. Each run loaded 919 local rules.

| Check | Observed result |
|---|---|
| Python baseline | 85 passed, 3 skipped |
| Python final | 100 passed, 0 failed, 4 opt-in Docker tests skipped |
| Standalone Compose config | Passed with default and isolated image names |
| Native PL1 | 11/11 smoke, 19/19 integration checks |
| Native PL2 | 11/11 smoke, 17/17 integration checks |
| Native PL3 | 11/11 smoke, 17/17 integration checks |
| Native PL4 | 11/11 smoke, 16/17 integration checks. T4 JSON failed and the suite exited nonzero |
| Correlation | 100/100 per level with ten threads |
| Negative level check | Both runners rejected PL2 against PL1 |
| Native recovery | Full WAF process group restart and subsequent shop plus WAF restart preserved the preceding log and passed smoke |

At PL1, two exploratory plain SELECT examples were allowed without SQL detector matches. At PL4 both produced 942260 and 920273. The final positive controls use constant-only set expressions, which triggered 942100 and 942190 at PL1. Both script fixtures triggered 941100, 941110 and 941160. Across the four levels all 16 positive controls were blocked with family evidence and 949110. The native shop log showed no matching T6 requests. The members URL with a query returned a shop-generated 403 at every level. Repeated internal slashes and encoded path separators retained their original targets at the audit and shop boundaries. These observations do not describe internal normalization or prove general attack protection.

### Optional performance baseline

One native PL1 run, ten warmups per group, then 100 fresh loopback connections to GET /catalog per group. The benchmark checks the shop body and status. Timing excludes audit lookup. CPU is total process CPU time for the shop and NGINX master and worker using Linux procfs. Summed resident memory may double-count shared pages. Samples are endpoints, not peaks.

| Workers | Completed | p50 ms | p95 ms | Requests/s | CPU seconds | RSS before and after MiB |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 100 | 0.681 | 0.803 | 1427.0 | 0.04 | 65.12 / 65.12 |
| 4 | 100 | 1.503 | 1.952 | 2612.9 | 0.07 | 65.24 / 65.24 |

These short samples have coarse CPU resolution. They establish neither capacity nor WAF overhead. A matched direct-shop run would be required to measure overhead.

## 9. Security and operations

- Keep the current non-root UID 10001, dropped capabilities, no-new-privileges, private loopback network and read-only smoke mount. The container root filesystem remains writable. Test a read-only root with explicit temporary mounts before adoption. The common image includes test code and WAF dependencies even for the shop.
- The base image digest and checkout and setup-python revisions are pinned to those resolved in [the successful baseline run](https://github.com/kirtanmaniar06-hub/WAFScope/actions/runs/52982616886). Debian package versions still follow the trixie repositories to receive fixes. CI records the four installed revisions for comparison. Review pins regularly and rerun the level matrix on updates. Evaluate a maintained official NGINX CRS 4 build separately. The launcher assumes Debian CRS 3 paths and initialization. Revalidate configuration, rules, JSON audit fields and expected decisions before migrating.
- Only audit.json and the preceding audit.previous are retained. A second successful restart replaces the older archive even if the newer run is empty. A long-running current log can grow without a size limit. Export evidence before further restarts and protect both audit and error logs because matched values can contain request data.
- Startup assumes one writer and trusted parent directories. Rollback covers handled errors before exec. It cannot guarantee recovery after a process kill during rotation, storage failure during restoration, a late bind race or an NGINX failure after exec. A readiness check and correlated smoke run remain necessary.
- Windows runs the host Python suite with Linux-only startup checks skipped. Ubuntu enables live tests, runs the level matrix and checks the exact PL4 signature. Cleanup runs on workflow failure and live tests register project-specific cleanup before startup. Hard cancellation can still leave resources.

References include [NGINX validation switches](https://nginx.org/en/docs/switches.html), [Docker build guidance](https://docs.docker.com/build/building/best-practices/) and the [official CRS container project](https://github.com/coreruleset/modsecurity-crs-docker).

## 10. Readiness

Suitable for a local review of the Day 1 changes. Require a fresh Linux Docker run and the Windows job before merging. Retain issue 6 and investigate the two newly observed strict-level blocks before recommending a client configuration.
