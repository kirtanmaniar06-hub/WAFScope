# Day 1 retest · 31 December 2026

Baseline 30036cc. Native loopback processes on Linux, NGINX 1.26.3, ModSecurity 3.0.14 and CRS 3.3.7. Each level used an independent firewall start and the same shop. The [Docker run](https://github.com/kirtanmaniar06-hub/WAFScope/actions/runs/52954334562) also checked that an incorrect level raises the expected mismatch error.

| Check | PL1 | PL2 | PL3 | PL4 |
|---|---|---|---|---|
| Ten original controls | 10/10 | 10/10 | 10/10 | 10/10 |
| T1 café | Allowed | Allowed | Blocked | Blocked |
| T2 exact audit URI | Pass | Pass | Pass | Pass |
| T3 concurrent correlation | 100/100 | 100/100 | 100/100 | 100/100 |
| T4 form | 30/30 | 30/30 | 30/30 | 30/30 |
| T4 JSON | 30/30 | 30/30 | 30/30 | **0/30** |
| T4 large form before | 28/30 | 29/30 | 30/30 | 30/30 |
| T4 large form after | 30/30 | 30/30 | 30/30 | 30/30 |
| T5 PUT and DELETE | Both refused | Both refused | Both refused | Both refused |

The shop previously closed before reading checkout bodies. A separate sequential PL1 check repeated the large form 300 times. Before the fix, 197 returned 200 and 103 returned 502. After reading the declared body with a 1 MiB limit, all 300 returned 200. T4 now checks the response status, audit method and URI, and the byte count reported by the shop. Equal length does not establish identical content. PL1 also checks 200 KiB and 1 MiB forms.

PL4 returned 403 for every benign JSON example. Audit records showed rule 920273 and blocking evaluation 949110. Keep the assertion and investigate during tuning. Changing the expected response or dropping the case would hide a false positive. The path check tests audit fidelity even when enforcement denies the request. Method refusals check policy, not shop compatibility.

The [test guide](../README.md#three-phase-checks) covers the current suites. The table above records the earlier native run. PRD Day 1 requires PL1 and PL3. PL2 extends coverage for the case study. These checks do not measure attack detection. Repeat them when moving from Debian CRS 3 to a pinned release image.
