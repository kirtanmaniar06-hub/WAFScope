# Day 2 acceptance record

The 1 January checklist has 318 IDs across 17 suites. On application commit
`52f461a`, 281 passed, 25 failed and 12 lacked reviewed inputs. The first
QA attempt incorrectly expected OPTIONS to be blocked. The installed CRS
initialization file permits it. The [corrected live run](https://github.com/kirtanmaniar06-hub/WAFScope/actions/runs/53175615588)
and [main run](https://github.com/kirtanmaniar06-hub/WAFScope/actions/runs/53156716864)
are the baseline for the live checks.

## How to read the record

The baseline column is historical. The verification column identifies where
to check this revision. The local checklist rerun passed all 259 local IDs,
including all 25 original failures. [Regression tests](../tests/unit/test_acceptance.py)
cover those failures with 18 test methods. Related IDs share assertions.
CI runs the repository suite, not 318 individual unittest methods. The original
one-off probes are recorded as outcomes below. Use the [CI workflow](../.github/workflows/lab.yml)
for the Docker and operating system checks, including the
[additional live probes](../tests/test_checklist_live.py).

The 12 fixture-dependent IDs stay open in [issue 2](https://github.com/kirtanmaniar06-hub/WAFScope/issues/2).
RUN-002 tests the replay path with inert policy controls. SEC-013 and SEC-014
use the method policy. Neither establishes attack coverage. DEP-025 checks
that [the PL4 finding](https://github.com/kirtanmaniar06-hub/WAFScope/issues/6)
is tracked. Its passing status does not mean checkout succeeded at PL4.

## Reproduce

Run `python -m unittest -v` from the project root with Python 3.12.
For the Linux checks start Docker Compose v2 and run
`WAFSCOPE_RUN_LIVE=1 python -m unittest -v`. The tests create isolated
projects and remove their own volumes. The separate PL1–4 workflow follows
the steps in [lab.yml](../.github/workflows/lab.yml). Keep client data out
of the repository and retain the evaluation split for a frozen candidate.

## What changed

- **Imports** reject ambiguous header names, malformed URLs, encoded field names that still contain escapes after one decode, invalid timestamps and excessive nesting. HAR previews retain a valid response status without using it as a label.
- **Evidence** requires the correct listener marker for replay and timing. SQLite rejects backwards run transitions. Invalid settings objects produce a controlled comparison error.
- **Metrics** include F1 when labelled security evidence exists. Timing rejects negative or nonfinite raw samples and retains negative differences. Benchmark failures suppress misleading throughput.
- **Exports** neutralize leading whitespace before formula prefixes and replace output files only after a successful write and flush. Invalid PL values are never echoed.


## Suite 1. Request-body handling — P0

| ID | Scenario | Expected | Baseline | Verification |
|---|---|---|---|---|
| WAF-001 | Valid request with Content-Length | Accepted and exact body size recorded | Passed | Local passed |
| WAF-002 | Empty request body | Accepted with zero bytes | Passed | Local passed |
| WAF-003 | Content-Length set to zero | Accepted | Passed | Local passed |
| WAF-004 | Content-Length at 1 MB limit | Accepted | Passed | Local passed |
| WAF-005 | Content-Length above 1 MB | Rejected with 413 | Passed | Local passed |
| WAF-006 | Negative Content-Length | Rejected with 400 | Passed | Local passed |
| WAF-007 | Non-numeric Content-Length | Rejected with 400 | Passed | Local passed |
| WAF-008 | Duplicate identical Content-Length | Rejected | Passed | Local passed |
| WAF-009 | Duplicate conflicting Content-Length | Rejected | Passed | Local passed |
| WAF-010 | Very long Content-Length | Rejected safely | Passed | Local passed |
| WAF-011 | Truncated request body | Rejected | Passed | Local passed |
| WAF-012 | Valid chunked body | Correct decoded size | Passed | Local passed |
| WAF-013 | Chunked body above size limit | Rejected | Passed | Local passed |
| WAF-014 | Invalid chunk-size syntax | Rejected | Passed | Local passed |
| WAF-015 | Missing chunk terminator | Rejected | Passed | Local passed |
| WAF-016 | Chunked body with trailers | Accepted only within limits | Passed | Local passed |
| WAF-017 | Excessive chunk count | Rejected | Passed | Local passed |
| WAF-018 | Content-Length and Transfer-Encoding together | Rejected | Passed | Local passed |
| WAF-019 | Unsupported transfer encoding | Rejected | Passed | Local passed |
| WAF-020 | Unicode request body | Correct UTF-8 byte count | Passed | Live CI |

## Suite 2. HTTP protocol and request-target fidelity — P0/P1

| ID | Scenario | Expected | Baseline | Verification |
|---|---|---|---|---|
| HTTP-001 | GET request | Correct routing and response | Passed | Live CI |
| HTTP-002 | POST request | Correct body handling | Passed | Live CI |
| HTTP-003 | HEAD request | No response body | Passed | Local passed |
| HTTP-004 | PUT request | Correct policy decision | Passed | Live CI |
| HTTP-005 | DELETE request | Correct policy decision | Passed | Live CI |
| HTTP-006 | PATCH request | Correct policy decision | Passed | Live CI |
| HTTP-007 | OPTIONS request | Correct policy decision | Passed | Live CI |
| HTTP-008 | Unsupported method | Correct WAF decision | Passed | Live CI |
| HTTP-009 | Query-string preservation | Original query preserved | Passed | Live CI |
| HTTP-010 | Percent-encoded path | Correct request-target handling | Passed | Live CI |
| HTTP-011 | Encoded slash | Consistent handling across layers | Passed | Live CI |
| HTTP-012 | Repeated slashes | Deterministic handling | Passed | Live CI |
| HTTP-013 | Unicode URL | Correct encoding and routing | Passed | Live CI |
| HTTP-014 | URL containing fragments | Fragment not incorrectly forwarded | Passed | Local passed |
| HTTP-015 | Empty query string | Correct handling | Passed | Live CI |
| HTTP-016 | Multiple query parameters | Correct preservation | Passed | Live CI |
| HTTP-017 | Malformed percent encoding | Safe rejection | Passed | Local passed |
| HTTP-018 | Long request target | Controlled rejection or handling | Passed | Local passed |
| HTTP-019 | Mixed-case HTTP methods | Consistent policy | Passed | Live CI |
| HTTP-020 | HTTP/1.1 persistent connections | No request-boundary confusion | Passed | Live CI |

## Suite 3. WAF/backend decision agreement — P0

| ID | Scenario | Expected | Baseline | Verification |
|---|---|---|---|---|
| DEC-001 | WAF allows normal GET | Shop receives request | Passed | Live CI |
| DEC-002 | WAF allows normal POST | Shop receives request | Passed | Live CI |
| DEC-003 | WAF blocks malicious request | Shop does not receive request | Missing input | Issue 2 |
| DEC-004 | Shop returns its own 403 | Classified as shop-denied | Passed | Live CI |
| DEC-005 | WAF returns 403 | Classified as WAF-blocked when evidence confirms it | Passed | Live CI |
| DEC-006 | Missing audit record | Invalid or incomplete evidence | Passed | Local passed |
| DEC-007 | Mismatched request marker | Invalid correlation | Passed | Local passed |
| DEC-008 | Wrong URI in audit record | Invalid correlation | Passed | Local passed |
| DEC-009 | Wrong HTTP method in audit record | Invalid correlation | Passed | Local passed |
| DEC-010 | Wrong body-byte count | Integrity failure | Passed | Local passed |
| DEC-011 | Duplicate request marker | Ambiguous evidence | Passed | Local passed |
| DEC-012 | Partial audit record | Incomplete evidence | Passed | Local passed |
| DEC-013 | Audit log truncation | Integrity issue reported | Passed | Local passed |
| DEC-014 | Audit log rotation | Correct correlation across supported history | Passed | Local passed |
| DEC-015 | Concurrent requests | No cross-request evidence correlation | Passed | Live CI |

## Suite 4. SQL injection and XSS regression — P1

| ID | Scenario | Expected | Baseline | Verification |
|---|---|---|---|---|
| SEC-001 | Basic SQL injection pattern | WAF decision recorded correctly | Missing input | Issue 2 |
| SEC-002 | SQL injection in query parameter | Correct WAF decision | Missing input | Issue 2 |
| SEC-003 | SQL injection in POST body | Correct WAF decision | Missing input | Issue 2 |
| SEC-004 | SQL injection in JSON body | Correct WAF decision | Missing input | Issue 2 |
| SEC-005 | Encoded SQL injection pattern | Correct WAF decision | Missing input | Issue 2 |
| SEC-006 | SQL keyword casing variations | Consistent evaluation | Missing input | Issue 2 |
| SEC-007 | Basic reflected XSS pattern | Correct WAF decision | Missing input | Issue 2 |
| SEC-008 | Script tag in query parameter | Correct WAF decision | Missing input | Issue 2 |
| SEC-009 | Script tag in POST body | Correct WAF decision | Missing input | Issue 2 |
| SEC-010 | HTML event-handler payload | Correct WAF decision | Missing input | Issue 2 |
| SEC-011 | Encoded XSS payload | Correct WAF decision | Missing input | Issue 2 |
| SEC-012 | Benign text containing SQL/XSS-like words | No unsupported claim of maliciousness | Passed | Live CI |
| SEC-013 | Audit rule ID for blocked request | Correct rule evidence | Passed | Live CI |
| SEC-014 | WAF block versus backend response | Correct classification | Passed | Live CI |

## Suite 5. Input validation and data models — P0/P1

| ID | Scenario | Expected | Baseline | Verification |
|---|---|---|---|---|
| VAL-001 | Valid case object | Accepted | Passed | Local passed |
| VAL-002 | Missing case ID | Rejected | Passed | Local passed |
| VAL-003 | Duplicate case ID | Rejected | Passed | Local passed |
| VAL-004 | Invalid HTTP method | Rejected | Passed | Local passed |
| VAL-005 | Invalid request path | Rejected | Passed | Local passed |
| VAL-006 | Invalid body representation | Rejected | Passed | Local passed |
| VAL-007 | Invalid case label | Rejected | Passed | Local passed |
| VAL-008 | Invalid category | Rejected | Passed | Local passed |
| VAL-009 | Invalid split name | Rejected | Passed | Local passed |
| VAL-010 | Missing required fields | Clear validation error | Passed | Local passed |
| VAL-011 | Extra unexpected fields | Handled according to schema | Passed | Local passed |
| VAL-012 | Extremely large input | Safely rejected | Passed | Local passed |
| VAL-013 | Deeply nested input | Bounded processing | Passed | Local passed |
| VAL-014 | Invalid timestamp | Rejected | Passed | Local passed |
| VAL-015 | Unicode fields | Correctly preserved | Passed | Local passed |
| VAL-016 | Empty optional headers | Correct handling | Passed | Local passed |

## Suite 6. Dataset management and integrity — P0

| ID | Scenario | Expected | Baseline | Verification |
|---|---|---|---|---|
| DATA-001 | Load valid JSONL dataset | Successful load | Passed | Local passed |
| DATA-002 | Empty JSONL file | Controlled result | Passed | Local passed |
| DATA-003 | Malformed JSON line | Rejected with useful location | Passed | Local passed |
| DATA-004 | Duplicate case IDs | Rejected | Passed | Local passed |
| DATA-005 | Duplicate request records | Correct duplicate handling | Passed | Local passed |
| DATA-006 | Conflicting labels | Rejected | Passed | Local passed |
| DATA-007 | Conflicting split assignments | Rejected | Passed | Local passed |
| DATA-008 | Missing dataset manifest | Controlled error | Passed | Local passed |
| DATA-009 | Invalid manifest hash | Integrity failure | Passed | Local passed |
| DATA-010 | Correct manifest hash | Verification succeeds | Passed | Local passed |
| DATA-011 | Modified dataset after manifest creation | Hash mismatch | Passed | Local passed |
| DATA-012 | Oversized dataset | Size limit enforced | Passed | Local passed |
| DATA-013 | Unicode body content | Correct hash | Passed | Local passed |
| DATA-014 | Different JSON key order | Canonical hash consistency | Passed | Local passed |
| DATA-015 | Different request body | Different hash | Passed | Local passed |
| DATA-016 | Invalid file path | Safe rejection | Passed | Local passed |
| DATA-017 | Dataset containing sensitive values | Rejected or sanitized as specified | Passed | Local passed |
| DATA-018 | Repeated dataset import | Deterministic outcome | Passed | Local passed |

## Suite 7. Dataset generation and split integrity — P1

| ID | Scenario | Expected | Baseline | Verification |
|---|---|---|---|---|
| COR-001 | Generate dataset twice with same seed | Identical output | Passed | Local passed |
| COR-002 | Generate with different seed | Expected reproducibility behaviour | Passed | Local passed |
| COR-003 | Validate generated case count | Matches configured count | Passed | Local passed |
| COR-004 | Validate generated IDs | Unique IDs | Passed | Local passed |
| COR-005 | Validate labels | Only permitted labels | Passed | Local passed |
| COR-006 | Validate categories | Correct categories | Passed | Local passed |
| COR-007 | Validate tuning/evaluation split | No leakage | Passed | Local passed |
| COR-008 | Duplicate request across splits | Detected | Passed | Local passed |
| COR-009 | Missing generated case | Detected | Passed | Local passed |
| COR-010 | Generated manifest hash | Matches dataset | Passed | Local passed |
| COR-011 | Unicode payload generation | Preserved | Passed | Local passed |
| COR-012 | Sensitive information in generated data | No real secrets | Passed | Local passed |
| COR-013 | Invalid generator arguments | Clear failure | Passed | Local passed |
| COR-014 | Empty generated dataset | Controlled behaviour | Passed | Local passed |

## Suite 8. HAR and access-log importers — P0/P1

| ID | Scenario | Expected | Baseline | Verification |
|---|---|---|---|---|
| IMP-001 | Valid HAR file | Imported successfully | Passed | Local passed |
| IMP-002 | Malformed HAR JSON | Rejected | Passed | Local passed |
| IMP-003 | Missing HAR entries | Controlled result | Passed | Local passed |
| IMP-004 | Missing request method | Rejected | Passed | Local passed |
| IMP-005 | Missing request URL | Rejected | Passed | Local passed |
| IMP-006 | HAR POST body | Correct reconstruction | Passed | Local passed |
| IMP-007 | Empty body | Distinguished from missing body | Passed | Local passed |
| IMP-008 | HAR form parameters | Correct reconstruction | Passed | Local passed |
| IMP-009 | Duplicate request headers | Explicit safe handling | Failed | Regression passed |
| IMP-010 | Invalid header entries | Rejected or skipped safely | Passed | Local passed |
| IMP-011 | HAR response metadata | Correct extraction | Failed | Regression passed |
| IMP-012 | Invalid URL | Rejected | Failed | Regression passed |
| IMP-013 | URL with credentials | Credentials removed | Passed | Local passed |
| IMP-014 | External destination URL | Not replayed externally | Passed | Local passed |
| IMP-015 | Valid access-log line | Correct parsing | Passed | Local passed |
| IMP-016 | Malformed access-log line | Rejected | Passed | Local passed |
| IMP-017 | Invalid timestamp | Rejected | Failed | Regression passed |
| IMP-018 | Unsupported method in log | Correct handling | Passed | Local passed |
| IMP-019 | Oversized log line | Safely rejected | Passed | Local passed |
| IMP-020 | Duplicate log entries | Correct duplicate handling | Passed | Local passed |
| IMP-021 | Unicode request target | Preserved safely | Passed | Local passed |
| IMP-022 | Sensitive query parameter | Sanitized | Passed | Local passed |
| IMP-023 | Import without confirmation | No registration | Passed | Local passed |
| IMP-024 | Preview without registration | Database unchanged | Passed | Local passed |
| IMP-025 | Incomplete imported request | Rejected or marked incomplete | Passed | Local passed |

## Suite 9. Sanitization and sensitive-data protection — P0

| ID | Scenario | Expected | Baseline | Verification |
|---|---|---|---|---|
| SAN-001 | Authorization header | Secret removed | Passed | Local passed |
| SAN-002 | Cookie header | Secret removed | Passed | Local passed |
| SAN-003 | Set-Cookie header | Secret removed | Passed | Local passed |
| SAN-004 | API-key query parameter | Secret removed | Passed | Local passed |
| SAN-005 | Password query parameter | Secret removed | Passed | Local passed |
| SAN-006 | Mixed-case sensitive key | Secret removed | Passed | Local passed |
| SAN-007 | Nested sensitive JSON key | Secret removed | Passed | Local passed |
| SAN-008 | Sensitive field inside array | Secret removed | Passed | Local passed |
| SAN-009 | URL credentials | Removed | Passed | Local passed |
| SAN-010 | Double-encoded sensitive key | Secret removed or import rejected | Failed | Regression passed |
| SAN-011 | Multiply encoded sensitive key | Secret removed or import rejected | Failed | Regression passed |
| SAN-012 | Duplicate allowlisted headers | Ambiguity handled safely | Failed | Regression passed |
| SAN-013 | Malformed percent escape | Safe rejection | Failed | Regression passed |
| SAN-014 | Protocol-relative URL | Rejected where external destination is prohibited | Failed | Regression passed |
| SAN-015 | Sensitive data in fragments | Not persisted | Passed | Local passed |
| SAN-016 | Sanitized preview | No secrets displayed | Passed | Local passed |
| SAN-017 | Sanitized database record | No secrets persisted | Passed | Local passed |
| SAN-018 | Repeated sanitization | Idempotent output | Passed | Local passed |
| SAN-019 | Very deeply nested JSON | Bounded processing | Failed | Regression passed |
| SAN-020 | Very long query string | Resource limits enforced | Passed | Local passed |

## Suite 10. SQLite database and migrations — P0

| ID | Scenario | Expected | Baseline | Verification |
|---|---|---|---|---|
| DB-001 | New database creation | Correct schema | Passed | Local passed |
| DB-002 | Schema version inspection | Correct version | Passed | Local passed |
| DB-003 | Existing v1 database migration | Migrates to v2 | Passed | Local passed |
| DB-004 | Existing v2 database startup | No unnecessary migration | Passed | Local passed |
| DB-005 | Future schema version | Safe rejection | Passed | Local passed |
| DB-006 | Migration rollback | Original database recoverable | Passed | Local passed |
| DB-007 | Dataset immutability | Modification rejected | Passed | Local passed |
| DB-008 | Configuration immutability | Modification rejected | Passed | Local passed |
| DB-009 | Completed run immutability | Modification rejected | Passed | Local passed |
| DB-010 | Insert result into closed run | Rejected | Passed | Local passed |
| DB-011 | Insert rule match into closed run | Rejected | Passed | Local passed |
| DB-012 | Invalid run-state transition | Rejected | Failed | Regression passed |
| DB-013 | Foreign-key enforcement | Invalid references rejected | Passed | Local passed |
| DB-014 | Concurrent database writes | Consistent result | Passed | Local passed |
| DB-015 | Repeated database opening | No corruption | Passed | Local passed |
| DB-016 | Migration trigger parity | Same intended protections as fresh database | Passed | Local passed |
| DB-017 | Interrupted migration | Recoverable state | Passed | Local passed |
| DB-018 | Duplicate migration execution | No duplicate schema objects | Passed | Local passed |

## Suite 11. Audit and evidence integrity — P0

| ID | Scenario | Expected | Baseline | Verification |
|---|---|---|---|---|
| AUD-001 | Valid audit record | Parsed correctly | Passed | Local passed |
| AUD-002 | Missing audit record | Incomplete evidence | Passed | Local passed |
| AUD-003 | Duplicate audit marker | Ambiguous evidence | Passed | Local passed |
| AUD-004 | Wrong request marker | Correlation failure | Passed | Local passed |
| AUD-005 | Wrong URI | Correlation failure | Passed | Local passed |
| AUD-006 | Wrong method | Correlation failure | Passed | Local passed |
| AUD-007 | Incorrect body-byte count | Integrity failure | Passed | Local passed |
| AUD-008 | Partial trailing JSON | Safely handled | Passed | Local passed |
| AUD-009 | Malformed JSON record | Error reported | Passed | Local passed |
| AUD-010 | Audit log truncation | Detected | Passed | Local passed |
| AUD-011 | Audit rotation | Correct history handling | Passed | Local passed |
| AUD-012 | Missing rule details | Incomplete classification | Passed | Local passed |
| AUD-013 | Duplicate rule IDs | No inflated case count | Passed | Local passed |
| AUD-014 | Concurrent request records | Correct correlation | Passed | Live CI |
| AUD-015 | Audit evidence from different configuration | Rejected as mismatched | Passed | Local passed |

## Suite 12. Replay engine and classifier — P0/P1

| ID | Scenario | Expected | Baseline | Verification |
|---|---|---|---|---|
| RUN-001 | Replay valid benign request | Correct result | Passed | Live CI |
| RUN-002 | Replay blocked security request | Correct result | Passed | Live CI |
| RUN-003 | Replay unsupported method | Correct result | Passed | Live CI |
| RUN-004 | Replay Unicode request | Fidelity maintained | Passed | Live CI |
| RUN-005 | Replay POST body | Exact byte count | Passed | Live CI |
| RUN-006 | Replay request with query parameters | Query preserved | Passed | Live CI |
| RUN-007 | WAF unavailable | Failure recorded | Passed | Local passed |
| RUN-008 | Shop unavailable | Failure recorded | Passed | Local passed |
| RUN-009 | Request timeout | Incomplete result | Passed | Local passed |
| RUN-010 | Missing audit evidence | Not marked verified | Passed | Local passed |
| RUN-011 | Mismatched audit evidence | Not marked verified | Passed | Local passed |
| RUN-012 | Configuration changed during run | Run invalidated or marked incomplete | Passed | Local passed |
| RUN-013 | Interrupted evaluation | Recovery state handled | Passed | Local passed |
| RUN-014 | Repeated evaluation | Separate run records | Passed | Local passed |
| RUN-015 | Redirect response | Not followed | Passed | Local passed |
| RUN-016 | External destination attempt | Blocked | Passed | Local passed |
| RUN-017 | Unexpected response marker | Invalid receipt | Passed | Local passed |
| RUN-018 | Shop returns 403 | Not misclassified as WAF block | Passed | Live CI |
| RUN-019 | Incorrect listener identity | Invalid result | Failed | Regression passed |
| RUN-020 | Partial evaluation | Incomplete run state | Passed | Local passed |

## Suite 13. Comparison engine — P1

| ID | Scenario | Expected | Baseline | Verification |
|---|---|---|---|---|
| CMP-001 | Compare identical runs | Zero differences | Passed | Local passed |
| CMP-002 | Compare run with itself | No outcome changes | Passed | Local passed |
| CMP-003 | Improved security detection | Correctly reported | Passed | Local passed |
| CMP-004 | Increased false positives | Correctly reported | Passed | Local passed |
| CMP-005 | Reduced false positives | Correctly reported | Passed | Local passed |
| CMP-006 | Missed security case | Correctly reported | Passed | Local passed |
| CMP-007 | Different configuration hashes | Difference identified | Passed | Local passed |
| CMP-008 | Different datasets | Compatibility assessed | Passed | Local passed |
| CMP-009 | Different case IDs | Unmatched cases reported | Passed | Local passed |
| CMP-010 | Incomplete base run | No unsupported conclusion | Passed | Local passed |
| CMP-011 | Incomplete candidate run | No unsupported conclusion | Passed | Local passed |
| CMP-012 | Duplicate rule matches | Counts not inflated | Passed | Local passed |
| CMP-013 | Same aggregate rate, different outcomes | Case-level differences exposed | Passed | Local passed |
| CMP-014 | Shop-denied to blocked transition | Correct categorization | Passed | Local passed |
| CMP-015 | Blocked to shop-denied transition | Correct categorization | Passed | Local passed |
| CMP-016 | Only policy controls | No misleading security metric | Passed | Local passed |
| CMP-017 | No valid security cases | Undefined metrics handled | Passed | Local passed |
| CMP-018 | Malformed stored run data | Safe failure | Failed | Regression passed |

## Suite 14. Metrics and evaluation correctness — P0/P1

| ID | Scenario | Expected | Baseline | Verification |
|---|---|---|---|---|
| MET-001 | All benign requests allowed | Correct TN | Passed | Local passed |
| MET-002 | All benign requests blocked | Correct FP | Passed | Local passed |
| MET-003 | All security requests blocked | Correct TP | Passed | Local passed |
| MET-004 | All security requests allowed | Correct FN | Passed | Local passed |
| MET-005 | Mixed classifications | Correct confusion matrix | Passed | Local passed |
| MET-006 | No predicted positive cases | Precision undefined | Passed | Local passed |
| MET-007 | False positives without true positives | Precision zero | Passed | Local passed |
| MET-008 | No actual positive cases | Recall undefined | Passed | Local passed |
| MET-009 | All cases invalid | Metrics undefined | Passed | Local passed |
| MET-010 | Policy controls present | Excluded from security metrics | Passed | Local passed |
| MET-011 | Duplicate rule IDs | Correct rule frequency | Passed | Local passed |
| MET-012 | Invalid results | Excluded from valid-case denominator | Passed | Local passed |
| MET-013 | Partial evidence | Completeness correctly reported | Passed | Local passed |
| MET-014 | Zero denominator | No division error | Passed | Local passed |
| MET-015 | Precision/recall/F1 calculation | Mathematically correct | Failed | Regression passed |

## Suite 15. Latency and performance measurement — P1/P2

| ID | Scenario | Expected | Baseline | Verification |
|---|---|---|---|---|
| LAT-001 | Valid baseline measurement | Recorded | Passed | Local passed |
| LAT-002 | Valid protected measurement | Recorded | Passed | Local passed |
| LAT-003 | Alternating measurement order | Correct pairing | Passed | Local passed |
| LAT-004 | Warm-up requests | Excluded from summary | Passed | Local passed |
| LAT-005 | Negative overhead | Correct reporting | Passed | Local passed |
| LAT-006 | Missing baseline marker | Invalid receipt | Passed | Local passed |
| LAT-007 | Missing protected marker | Invalid receipt | Failed | Regression passed |
| LAT-008 | Incorrect listener marker | Rejected | Passed | Local passed |
| LAT-009 | Configuration hash mismatch | Rejected | Passed | Local passed |
| LAT-010 | Missing shop receipt | Pair excluded | Passed | Local passed |
| LAT-011 | Incorrect body-byte receipt | Pair excluded | Passed | Local passed |
| LAT-012 | NaN latency value | Rejected | Failed | Regression passed |
| LAT-013 | Infinite latency value | Rejected | Failed | Regression passed |
| LAT-014 | Negative latency value | Rejected | Failed | Regression passed |
| LAT-015 | Sender exception | Controlled failure | Failed | Regression passed |
| LAT-016 | All measurements excluded | No valid result | Passed | Local passed |
| LAT-017 | Invalid repetition count | Rejected | Passed | Local passed |
| LAT-018 | Invalid worker count | Rejected | Passed | Local passed |
| LAT-019 | Zero successful requests | No misleading throughput | Failed | Regression passed |
| LAT-020 | CPU/memory statistics unavailable | Graceful degradation | Failed | Regression passed |

## Suite 16. Docker, startup, recovery and CI — P0/P2

| ID | Scenario | Expected | Baseline | Verification |
|---|---|---|---|---|
| DEP-001 | Clean Docker build | Successful build | Passed | Live CI |
| DEP-002 | Compose configuration validation | Valid configuration | Passed | Live CI |
| DEP-003 | Shop container isolation | No external network | Passed | Live CI |
| DEP-004 | WAF/shop shared network namespace | Correct connectivity | Passed | Live CI |
| DEP-005 | No host-published ports | Verified | Passed | Live CI |
| DEP-006 | Container capabilities dropped | Verified | Passed | Live CI |
| DEP-007 | Non-root or intended user permissions | Verified | Passed | Live CI |
| DEP-008 | Runtime directory created | Secure permissions | Passed | Local passed |
| DEP-009 | Existing runtime directory with broad permissions | Safe failure or correction | Passed | Local passed |
| DEP-010 | Missing CRS rules | Clear startup failure | Passed | Local passed |
| DEP-011 | Invalid symlink target | Safe failure | Passed | Local passed |
| DEP-012 | Existing regular file at symlink location | Safe failure | Passed | Local passed |
| DEP-013 | Invalid NGINX configuration | Startup rejected | Passed | Local passed |
| DEP-014 | NGINX process failure | Health becomes unhealthy | Passed | Live CI |
| DEP-015 | WAF restart | Service recovers | Passed | Live CI |
| DEP-016 | Shop restart | Service recovers | Passed | Live CI |
| DEP-017 | Repeated restart | No unexpected data loss | Passed | Live CI |
| DEP-018 | Audit volume persistence | Expected retention | Passed | Live CI |
| DEP-019 | Docker cleanup after failed test | Containers removed safely | Passed | Live CI |
| DEP-020 | Ubuntu CI unit suite | Passes | Passed | Live CI |
| DEP-021 | Windows CI unit suite | Passes | Passed | Live CI |
| DEP-022 | Ubuntu live integration suite | Passes | Passed | Live CI |
| DEP-023 | Windows-specific symlink limitations | Explicit skip where necessary | Passed | Live CI |
| DEP-024 | PL1, PL2, PL3 checks | Correct outcomes | Passed | Live CI |
| DEP-025 | PL4 known finding | Exact known issue tracked | Passed | Live CI |

## Suite 17. CLI, exports and operational safety — P1/P2

| ID | Scenario | Expected | Baseline | Verification |
|---|---|---|---|---|
| CLI-001 | CLI help | Correct commands displayed | Passed | Local passed |
| CLI-002 | Invalid command | Controlled error | Passed | Local passed |
| CLI-003 | Invalid paranoia level | Rejected | Passed | Local passed |
| CLI-004 | Missing required argument | Clear usage error | Passed | Local passed |
| CLI-005 | Invalid environment variable | Controlled failure | Passed | Local passed |
| CLI-006 | Doctor with all services healthy | Healthy status | Passed | Live CI |
| CLI-007 | Doctor with WAF unavailable | Degraded status | Passed | Local passed |
| CLI-008 | Doctor with shop unavailable | Degraded status | Passed | Local passed |
| CLI-009 | Offline doctor mode | No HTTP calls | Passed | Local passed |
| CLI-010 | Dataset listing | Correct records | Passed | Local passed |
| CLI-011 | Dataset import | Correct registration | Passed | Local passed |
| CLI-012 | Import without confirmation | No registration | Passed | Local passed |
| CLI-013 | History listing | Correct historical records | Passed | Local passed |
| CLI-014 | Run report | Correct report | Passed | Local passed |
| CLI-015 | Run comparison | Correct comparison | Passed | Local passed |
| CLI-016 | JSON export | Valid JSON | Passed | Local passed |
| CLI-017 | CSV export | Valid CSV | Passed | Local passed |
| CLI-018 | CSV formula injection | Formula neutralized | Passed | Local passed |
| CLI-019 | Formula preceded by whitespace | Formula neutralized | Failed | Regression passed |
| CLI-020 | Formula preceded by tab/control character | Formula neutralized | Failed | Regression passed |
| CLI-021 | Unicode CSV values | Correct preservation | Passed | Local passed |
| CLI-022 | CSV commas, quotes and newlines | Correct escaping | Passed | Local passed |
| CLI-023 | Unwritable export path | Controlled failure | Passed | Local passed |
| CLI-024 | Failed export to existing file | Existing file preserved | Failed | Regression passed |
| CLI-025 | Error output contains secrets | No sensitive information exposed | Failed | Regression passed |
