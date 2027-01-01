# WAFScope · Day 2

Start with the [CLI walkthrough](docs/cli.md) to replay the tuning set, compare levels, import reviewed samples and export results. The bundled set has 300 benign cases and 100 policy controls. [Coverage limits](docs/imports.md) explain why attack detection rates remain unavailable. The dashboard and release are scheduled in the [project plan](docs/PRD.md).

## Day 2 verification

See the [318-case acceptance record](docs/acceptance.md) for the baseline,
regression fixes and missing inputs. After updating, rebuild the image and
recreate the lab services. The runner now checks the listener identity on
every replay. An old image without the protected marker will fail readiness.

## Run the isolated lab

Install Docker Desktop with Linux containers or Docker Engine with Compose v2. Start Docker. Open a terminal in the directory containing compose.yaml. Internet is required to build the image. The three running services share a loopback-only network with no host ports.

Run ten controls and the additional café search at level 1.

```sh
docker compose up --build --abort-on-container-exit --exit-code-from smoke
```

Look for `PASS PL1: 10 linked transactions`. Also check for `PASS PL1: café allowed`. The containers stop when the checks finish. Now rerun at level 3. On Windows PowerShell use the following commands.

```powershell
$env:PL = "3"
docker compose up --abort-on-container-exit --exit-code-from smoke
Remove-Item Env:PL
```

On macOS or Linux use the following command.

```sh
PL=3 docker compose up --abort-on-container-exit --exit-code-from smoke
```

Expect `PASS PL3: 10 linked transactions` followed by `PASS PL3: café blocked`. Changing PL changes the Compose service command. Use up so Compose picks up that change. The probe reads the level from ModSecurity's transaction variables. Rule 10002 records it solely for diagnostics.

## Read the output

Seven ordinary requests should reach the shop with 200, including the readiness probe. The shop refuses /members with 403 and a shop response marker. Two harmless requests use an unsupported method and should be refused by CRS with rules 911100 and 949110. Each JSON result links the method, path, unique marker, status, outcome and rule IDs. This narrow classifier covers these controls only. Do not interpret these counts as detection rates.

## Diagnose and remove

- If Docker is unavailable, start the engine and check `docker info` and `docker compose version`.
- For startup failures run `docker compose logs shop waf smoke`. Check the first error and the printed CRS version. The configuration targets Debian trixie's CRS 3 layout. Unexpected versions, missing logs or mismatched levels fail the check.
- For unit tests run `python -m unittest -v` using Python 3.12. No pip dependencies are needed.
- Compose checks NGINX at a separate loopback-only health listener (18082/healthz) and the shop separately. The smoke and integration clients then verify the full path through the firewall on /ready.
- Runtime files live in /tmp/waf. Existing Docker volumes from earlier versions may still contain old runtime files.
- Each WAF start rotates audit.json to audit.previous, replacing the older backup. Export evidence before restarting twice. This limits history across starts only.
- Stop and retain local evidence with `docker compose down`. To delete the project’s audit and history volumes use `docker compose down -v`. Optionally remove the local image with `docker image rm wafscope-local:0.1`.

## Verification record

The original unit suite now runs alongside the [three-phase checks](#three-phase-checks). The initial native Linux checks used two smoke runs using NGINX 1.26.3, ModSecurity 3.0.14 and CRS 3.3.7. Each level produced 10 linked records. Compose configuration validation passed. The [original Docker smoke run](https://github.com/kirtanmaniar06-hub/WAFScope/actions/runs/52952081325) passed on GitHub Actions. A timed release install remains a Day 5 requirement. The Dockerfile uses Debian packages to mirror this test. Resolve and pin a maintained release image before client testing. Use reviewed, de-identified data only.

## Extended checks

| Suite | What it checks | How to run |
|---|---|---|
| [Unit](tests/unit/test_smoke.py) | Audit correlation and decision logic | `python -m unittest -v` |
| [Reliability](tests/unit/test_reliability.py) | Framing, concurrency, startup and rotation | `python -m unittest tests.unit.test_reliability -v` |
| [Fidelity](tests/unit/test_fidelity.py) | Request identity, byte counts, transport errors and offsets | `python -m unittest tests.unit.test_fidelity -v` |
| [Smoke](tests/smoke/smoke.py) | Ten local controls and the café level check | Compose command above |
| [Integration](tests/integration/test_firewall.py) | Concurrency, request fidelity, checkout bodies and method policy | Commands below |

Rebuild after changing the tests. The image includes the suite, so no host file mount is needed. From the repository root in Bash, run

```bash
docker compose build shop
export PL=1
docker compose down
docker compose run --rm smoke python -m tests.integration.test_firewall --level "$PL"
docker compose down
unset PL
```

For Windows PowerShell use the following commands from the same directory.

```powershell
docker compose build shop
$env:PL = "1"
docker compose down
docker compose run --rm smoke python -m tests.integration.test_firewall --level $env:PL
docker compose down
Remove-Item Env:PL
```

Repeat with PL=2 and PL=3. CI checks these three levels and rejects both PL2 and PL3 claims against PL1. It also runs PL4. The integration command exits with failure when PL4 blocks JSON checkout. CI warns only for the exact known signature in issue #6 (30 identical blocks, rules 920273 and 949110, no other failures). Any different failure fails CI. See [the retest](docs/retest.md). Do not count the café or method-policy controls as attack detections.

## Three-phase checks

Run `python -m unittest tests.test_all_phases -v` from the repository root.
Run `python -m unittest -v` for the full suite. Live Compose tests are opt-in.
On Windows, if directory symlinks are unavailable, the configuration-generation test reports a separate skip. Linux CI exercises it.

To include the live tests on Linux or macOS, start Docker and run

```bash
WAFSCOPE_RUN_LIVE=1 python -m unittest tests.test_all_phases -v
```

On Windows PowerShell with Linux containers, run

```powershell
$env:WAFSCOPE_RUN_LIVE = "1"
try {
    python -m unittest tests.test_all_phases -v
} finally {
    Remove-Item Env:WAFSCOPE_RUN_LIVE
}
```

The live checks use disposable Compose projects for startup, request correlation, replay, imports, comparison, paired timing, exports, recovery and restart. Ubuntu CI also checks the PL4 finding separately.
