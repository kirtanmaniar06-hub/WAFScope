# WAFScope | Product requirements and delivery plan

**Revision 0.1 · 31 December 2026 · Cehpoint engineering lab**

## Decision to support

An engineer considering PL3 needs to know which previously blocked security cases get through and which customer actions break. The product must show both, even when the overall numbers improve. Every verdict is limited to the named dataset and the exact configuration tested.

## Experience and user stories

| As a user I need to… | Acceptance test |
|---|---|
| Install on a clean computer | With Docker Compose v2 running, follow only the README and complete the first sample in under 15 minutes. Record OS, network, image pull and total time. |
| Verify my environment | Overview reports shop, WAF, engine, CRS, effective level and audit readiness separately. A failure prevents scoring and gives a diagnostic. |
| Evaluate exported traffic privately | Datasets accepts HAR and Combined access logs, previews redactions and counts skipped, partial and complete entries. A reviewer can find an imported case in Run History. |
| Compare PL1 with PL3 | Test Lab starts a versioned run. Compare lists changed settings, per-class deltas, new misses and newly blocked benign IDs. |
| Investigate checkout | Business Impact filters to checkout and shows blocked / valid labeled checkout cases. Each row opens response status, evidence, rule IDs and prior outcome. |
| Review a change | Tuning Advisor groups recurring confirmed false positives, explains scope and risk, and creates a draft only on human approval. Retesting preserves the baseline. |
| Automate evaluation | CLI emits JSON using the same logic as the UI. Exit 0 for pass, 1 for policy regression, 2 for incomplete or failed evaluation. |
| Explain results to a client | Reports prints the baseline, changes, measured trade-offs, coverage and limitations without raw customer requests. |

## Architecture

~~~mermaid
flowchart TD
  U[React dashboard] --> A[FastAPI and single worker]
  C[CLI] --> A
  A --> D[(SQLite)]
  A --> W[NGINX with ModSecurity and CRS]
  W --> S[Local shop]
  W --> L[(Temporary audit volume)]
  L --> A
  A --> R[Comparison and review]
~~~

Day 1 uses three processes called shop, waf and smoke. They share a loopback network with no published ports. The release replaces smoke with a manager serving the compiled React app and API on localhost. Keep the shop and WAF internal with an isolated network. The manager accepts no target URL. Keep the Docker socket out of the application. Use a validated configuration file, syntax check, WAF-side reload and independent active-setting check. Serialize changes and runs. On failure keep the last verified version and record the error. Day 1 currently changes levels by restarting the firewall process with a newly rendered configuration.

## Data contract

~~~mermaid
erDiagram
  DATASET ||--o{ CASE : contains
  DATASET ||--o{ RUN : evaluated
  CONFIG ||--o{ RUN : governs
  RUN ||--o{ RESULT : produces
  CASE ||--o{ RESULT : identifies
  RESULT ||--o{ RULE_MATCH : records
  RUN ||--o{ PROPOSAL : supports
~~~

| Entity | Required fields and constraints |
|---|---|
| Dataset | ID, version, canonical content hash, provenance, import summary. Immutable after use. |
| Case | Dataset ID, stable case ID, method, sanitized path and body, allowlisted headers, class, label, operation, split, completeness. Unique within dataset. |
| Config | ID, version, PL, threshold, reviewed exclusions, rendered hash, prior ID. Keep revisions. |
| Run | ID, dataset and config IDs, engine, CRS, image digest, effective settings, times, state, error. One active run. |
| Result | Run and case IDs, attempt, unique marker, HTTP status, upstream evidence, audit reference, duration, decision, reason. Score one final result per case. |
| Rule match | Result ID, rule ID, phase, role and sanitized variable name. Index rule ID. |
| Proposal | Source run, evidence IDs, scope, justification, decision, candidate config and verification run. |

## Processing and decision rules

1. Validate local files with size and entry limits. Discard destinations, redirects, credentials, cookies and sensitive values before persistence. Preview redactions and disclose that altered fields may affect outcomes. Never infer benign intent from an export. Separate incomplete log records. Never store raw HAR in Git.
2. Freeze a reviewed dataset with provenance and licenses. Include SQL injection, XSS, path traversal, command injection and SSRF regression classes plus synthetic shop operations. Reserve related journeys together in a holdout set. Track distinct cases and limited class coverage.
3. Confirm the active configuration. Correlate each transaction by a fresh marker and check method, URI and status. Missing, ambiguous or inconsistent evidence must prevent a passing run. Record timeouts and interrupted runs. Never treat a 403 alone as a WAF block.
4. Count an enforced block on a known attack as TP, a forwarded attack as FN, a blocked benign request as FP and a forwarded benign request as TN for inbound WAF scoring. Record application rejection separately. Exclude controls, incomplete and unlabeled cases from labeled rates. Report unlabeled block counts separately.
5. Detection = TP / (TP + FN) per class. False-positive rate = FP / (FP + TN) per operation and overall. Empty denominators show N/A. Count each case once and report distinct affected cases per rule and level. Separate scoring rules from detection rules.
6. Alternate equivalent protected and baseline requests after warm-up. Use the same proxy and shop, sequential execution and repeated successful benign pairs. Show median paired overhead, p95 times and pair count. Never compare a blocked response with a completed checkout.
7. Compare identical case versions by ID. Flag other comparisons as descriptive only. A newly missed case remains visible even if total detection increases. Show both the human-readable config diff and the underlying revision hashes.
8. Rank confirmed false positives by operation and recurring rule/field associations. Do not infer causation from a match. Explain business impact and missing coverage. Require a reviewed candidate and full rerun including held-out cases. Show newly missed and newly blocked cases explicitly.
9. Optional acceptance policy checks minimum detection, maximum false positives, critical workflow failures and latency budget. Return insufficient evidence if the run lacks required coverage. Never silently choose the least bad configuration.

## Five-day delivery gates

| Day | Build order | Evidence to close the day |
|---|---|---|
| 1 | Local shop, NGINX, CRS, config proof, marker and parser | Ten linked controls each at PL1 and PL3. Distinguish both sources of 403. Repeat via Compose. |
| 2 | Versioned SQLite schema, curated datasets, metrics, latency and CLI | CLI produces a reproducible result and case diff. Unit tests cover missing evidence, denominator zero, duplicates and same totals with different outcomes. |
| 3 | API, dashboard, history, imports and request details | Browser smoke test imports a sanitized sample and finds it after restart. Start clean-machine install rehearsal. |
| 4 | Config comparison, business impact, recommendation review, CI, fault tests | Explain one blocked case from both runs. Verify change approval, failed startup, delayed logs and no external requests. |
| 5 | Freeze, case study, clean install, documentation, release | Run PL1, PL2, PL3 and a reviewed candidate on frozen data. Report actual trade-offs. Verify ZIP on fresh host, README, uninstall, CHANGELOG, 5–8 minute demo, Drive link and access. |

## Release boundary

All original lab requirements take precedence. First differentiator is checkout impact beside case-level regressions. Add saved regression cases, policy ranking and browser printing when the gates pass. Defer full journey simulation, shadow preview and scheduled jobs. Exclude live targets, a new detection engine, automatic security changes and commercial WAF integration.

## Engineering references

- [CRS official container variants](https://github.com/coreruleset/modsecurity-crs-docker)
- [CRS scoring model](https://coreruleset.org/docs/2-how-crs-works/2-1-anomaly_scoring/)
- [NGINX connector](https://github.com/owasp-modsecurity/ModSecurity-nginx)
- [Docker restart behavior](https://docs.docker.com/reference/cli/docker/compose/restart/)
