# Day 2 · Phase 5 · Custom imports, sanitization and dataset review

This phase adds local importers for browser HAR files and Combined Access Logs (`wafscope.importers`), a sanitization layer (`wafscope.sanitizer`), and a completeness review of the bundled 400-record dataset. All imported requests are restricted to the isolated local lab and are never replayed to external hosts.

## Review before registration

Only HTTP(S) URLs and local paths beginning with a single slash are accepted.
Malformed escapes, duplicate allowlisted headers, ambiguous encoded query or
form names and JSON values beyond 64 levels are rejected. Combined logs need a
valid timestamp such as `01/Jan/2027:10:00:00 +0000`. A HAR response status in
the range 100–599 is available on the preview record. Response content is discarded.

Existing snapshots are immutable. If an older import may contain sensitive
values, isolate that history and re-import an approved sanitized copy in a
fresh project. Do not reuse or distribute the old history or audit logs.

## Supported formats

### 1. HAR (`wafscope.importers.har`)
- Reads UTF-8 JSON containing `log.entries[].request`.
- Extracts `method`, origin-form relative `path` + sanitized query string, allowlisted headers (`Accept`, `Accept-Language`, `Content-Type`), and supported bodies (`application/json`, `application/x-www-form-urlencoded`, including `postData.params`).
- Rejects unsupported methods, unsupported content types on requests carrying bodies, malformed entries, and bodies over 1 MiB.
- Enforces file limit `32 MiB` and record limit `10,000`.

### 2. Combined Access Log (`wafscope.importers.access_log`)
- Parses standard NGINX/Apache Combined Log Format:
  `host ident user [time] "METHOD TARGET PROTO" status bytes "referer" "user-agent"`
- Extracts `method`, origin-form relative `path` + sanitized query string, and `original_status` (stored as metadata only, never used as a WAF label).
- Never invents missing request bodies, headers, or labels.
- Marks imported log entries as `completeness = "partial"` with notes (`missing_request_headers`, and `missing_request_body` for body-bearing methods).

## Sanitization policy (`wafscope.sanitizer`)

Before any record enters a preview or SQLite:
- **Headers:** drops all sensitive/non-allowlisted headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, `X-Auth-Token`, `X-CSRF-Token`, `X-Session-ID`, `Host`, etc.) and keeps only `Accept`, `Accept-Language`, and supported `Content-Type`.
- **Destinations:** strips scheme, host, port, and fragment so only origin-form relative targets remain.
- **Query, form and nested JSON fields:** recursively drops keys matching `SECRET_KEYS` plus extra sensitive keys (`auth`, `bearer`, `ssn`, `email`, `phone`, `phonenumber`, etc.) and external redirect values (`redirect`, `redirect_uri`, `next`, `return_url`).
- **Logging:** rejected records are counted by reason code only. Inspect and de-identify paths, free text and custom fields before mounting samples. Key-based redaction cannot identify every secret. Audit and SQLite volumes retain request data.
- **Disclosure:** redacted field names are recorded per record so reviewers know sanitization altered the request before replay.

## Preview and registration

Every import produces an `ImportPreview` summarizing `total_input`, `accepted`, `rejected`, `duplicates`, `sanitized`, `unlabelled`, `partial`, and `rejection_reasons`.

- Records start **unlabelled** (`label = None`, `expected = None`).
- `register_import()` requires `confirmed=True` and an explicit `label` (`"benign"` or `"security"`).
- Partial records stay in preview. The explicit `--reconstruct-get` option creates new benign path-only cases from GET-only logs. Their source is `reconstructed-log-get-v1`. The dataset records `imported-access-log-get` to distinguish reconstruction from complete captures.
- Reviewed security imports require an explicit category, a non-private review reference (`--provenance`) and a license identifier (`--license`). The operator must verify the authorization, labels and sanitized content. The CLI checks metadata presence and cannot verify those assertions.
- Follow the [Docker walkthrough](cli.md) for registration, numeric dataset IDs and replay.
- Registration preserves the default `wafscope-shop` v`1.0.0` dataset and never overwrites an existing `(name, version)` entry.
- Registered imports receive canonical SHA-256 content fingerprints via `wafscope.datasets.freeze`.

## Completeness review of `wafscope-shop` 1.0.0 (400 records)

| Segment | Count | Split (tuning / evaluation) | Nature | Eligible for detection rate? |
|---|---:|---:|---|---|
| `shop-journeys-v1` (benign) | 300 | 240 / 60 | Synthetic shopping requests across 8 operations | False-positive rate only |
| `policy-controls-v1` (controls) | 100 | 80 / 20 | Inert SQL/markup/path/command/URL policy probes | **No** (reported separately under `controls`) |
| Confirmed attack fixtures | 0 | 0 / 0 | Not yet onboarded | Required before `detection_rate`, `false_negative_rate`, and `precision` become non-null |

### What is currently missing
- Representative, authorized, reviewed defensive regression fixtures covering SQLi, XSS, path traversal, command injection, and SSRF with documented provenance, licensing, and ground-truth labels.
- Therefore, **`detection_rate`, `false_negative_rate`, and `precision` remain `None` (N/A)** on the bundled dataset. Policy control agreement must never be presented as attack detection evidence.

### Process for onboarding authorized fixtures
1. Confirm written authorization and license compatibility for every fixture.
2. Record provenance, source reference, expected policy, and target class.
3. Group related variants under a shared `group` ID so they stay together in a single split (`tuning` or `evaluation`).
4. Sanitize all fields and verify with `wafscope.validator.validate_case()`.
5. Bump the dataset version, regenerate `manifest.json`, review the diff, and keep the held-out evaluation split frozen until final evaluation.
