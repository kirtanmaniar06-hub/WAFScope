# WAFScope shop fixtures · 1.0.0

Use [default.jsonl](default.jsonl) with [manifest.json](manifest.json). The file contains 400 complete HTTP request descriptions. The generator only writes files. It never opens a network connection. All names, contact details, product references and reviews are fictional.

## What the counts mean

| Family | Tuning | Held out | Total |
|---|---:|---:|---:|
| Browsing | 32 | 8 | 40 |
| Search | 40 | 10 | 50 |
| Authentication | 24 | 6 | 30 |
| Cart | 24 | 6 | 30 |
| Checkout | 40 | 10 | 50 |
| Reviews | 32 | 8 | 40 |
| Profile | 24 | 6 | 30 |
| Internationalisation | 24 | 6 | 30 |
| SQL syntax | 16 | 4 | 20 |
| Inert markup | 16 | 4 | 20 |
| Relative paths | 16 | 4 | 20 |
| Command placeholders | 16 | 4 | 20 |
| Reserved URL values | 16 | 4 | 20 |
| **Total** | **320** | **80** | **400** |

The 300 benign cases represent ten shopping journeys with 30 independent requests each. Two complete journeys, boots and scarf, are held out. Several journeys use the same endpoint templates. This split measures variation within a workload and does not establish generalisation to unfamiliar applications. The shop does not implement accounts, stateful carts or payments. Authentication cases use fictional identity fields only.

The 100 security controls use 25 distinct input values. Each occurs in a search query, a review form, a JSON checkout note and a JSON profile field. One group of four requests per category is held out. Each group stays in one split. Reserve the evaluation split until configuration choices are frozen. Report the number of groups alongside request counts.

## How to interpret results

- `shop-journeys-v1` marks synthetic benign requests. Expected policy is allow, including PATCH, DELETE and PUT. Check business intent before acting on a block. The coffee journey includes the Day 1 café search, Unicode path, repeated query and JSON delivery note from [issue 6](https://github.com/kirtanmaniar06-hub/WAFScope/issues/6). All are in tuning.
- `policy-controls-v1` marks synthetic policy probes. The label `security` and expectation `blocked` express a deliberately strict test policy. They do not establish that an input is an exploit or that a given CRS level should block it. An allowed control merits review. **Do not pool these rows with confirmed attack samples or report their block rate as attack detection.** Track policy agreement separately by source, group, input location and rule evidence. A generic character rule can block a sample without matching its intended family.
- SQL cases use constant expressions. Markup contains no executable script. Relative paths refer to invented fixture names. Command markers contain no working command. Reserved .invalid URLs appear only as field values. The shop never executes, opens or resolves them. URL cases cannot demonstrate actual server-side fetching. No live destination is part of the request schema.
- No public payload list has been imported. The examples are original synthetic inputs, including controls from the Day 1 tests. The [CRS rule-group guide](https://coreruleset.org/docs/6-development/6-1-contribution-guidelines/) informed the labels. [IANA's .invalid entry](https://www.iana.org/domains/root/db/invalid) explains the reserved names. The upstream [CRS project](https://github.com/coreruleset/coreruleset) is Apache-2.0. Its license does not grant a license for the original fixtures. NOASSERTION records that the repository owner has not chosen a separate dataset license.

## Verify locally

From the repository root with Python 3.12, run the following before making changes.

```sh
python -m unittest tests.unit.test_corpus -v
```

The tests independently check the counts and splits, origin-form paths, credential-free authentication fixtures, Day 1 cases, placement groups, SQLite round trip and regeneration in a temporary directory. They make no firewall requests. The live Docker suite runs the same checks inside the built image.

To inspect the verified set from a Python shell, run the following.

```python
import json
from pathlib import Path
from wafscope.datasets import load_dataset

root = Path("datasets")
manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
dataset = load_dataset(root / "default.jsonl", manifest)
print(dataset.summary())
print(dataset.warnings)
```

To intentionally rebuild both tracked files, use `python -m tools.build_datasets`. The release timestamp is fixed for repeatability. When revising the data, preserve existing IDs, bump VERSION and CREATED in the generator, review the diff and rerun the tests. The manifest fingerprint covers canonical case content. No customer exports belong in this directory.
