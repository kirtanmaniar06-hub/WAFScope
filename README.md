# WAFScope · Day 1

This engineering milestone checks whether a firewall result can be traced back to a request and an active paranoia level. The dashboard, imports and full evaluation are scheduled in [the product requirements and five-day plan](docs/PRD.md). This is a smoke test, not the submission release.

## Run the isolated lab

Install Docker Desktop with Linux containers or Docker Engine with Compose v2. Start Docker. Open a terminal in the directory containing compose.yaml. Internet is required to build the image. The three running services share a loopback-only network with no host ports.

Run the ten controls at level 1.

```sh
docker compose up --build --abort-on-container-exit --exit-code-from smoke
```

Look for `PASS PL1: 10 linked transactions`. The containers stop when the checks finish. Now rerun at level 3. On Windows PowerShell use the following commands.

```powershell
$env:PL = "3"
docker compose up --abort-on-container-exit --exit-code-from smoke
Remove-Item Env:PL
```

On macOS or Linux use the following command.

```sh
PL=3 docker compose up --abort-on-container-exit --exit-code-from smoke
```

Expect `PASS PL3: 10 linked transactions`. Changing PL changes the Compose service command. Use up so Compose picks up that change. The probe reads the level from ModSecurity's transaction variables. Rule 10002 records it solely for diagnostics.

## Read the output

Seven ordinary requests should reach the shop with 200, including the readiness probe. The shop refuses /members with 403 and a shop response marker. Two harmless requests use an unsupported method and should be refused by CRS with rules 911100 and 949110. Each JSON result links the method, path, unique marker, status, outcome and rule IDs. This narrow classifier covers these controls only. Do not interpret these counts as detection rates.

## Diagnose and remove

- If Docker is unavailable, start the engine and check `docker info` and `docker compose version`.
- For startup failures run `docker compose logs shop waf smoke`. Check the first error and the printed CRS version. The configuration targets Debian trixie's CRS 3 layout. Unexpected versions, missing logs or mismatched levels fail the check.
- For unit tests run `python -m unittest -v` using Python 3.12. No pip dependencies are needed.
- Stop and retain local evidence with `docker compose down`. To delete the project's evidence volume use `docker compose down -v`. Optionally remove the local image with `docker image rm wafscope-local:0.1`.

## Verification record

On 31 December 2026 the Python scripts passed 7 unit tests and two native Linux smoke runs using NGINX 1.26.3, ModSecurity 3.0.14 and CRS 3.3.7. Each level produced 10 linked records. The [sample output](docs/day1.txt) is from these native processes. Compose configuration validation passed. Container build, cold install time and GitHub Actions execution still require a Docker host. The Dockerfile uses Debian packages to mirror this test. Resolve and pin a maintained release image before client testing. Use only the supplied synthetic controls for this milestone.
