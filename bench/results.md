# safedeps benchmark results

Model-free benchmark: runs `check_deps.py` (live OSV.dev queries) over a
25-package hand-labeled corpus (`bench/cve_corpus.py`) and scores
detection against the labels. No LLM involved -- this measures the grounding
data source itself.

**Precision: 1.000**  (TP=15, FP=0)
**Recall: 1.000**  (TP=15, FN=0)
True negatives: 10

`advisories` below is the raw OSV.dev hit count before the CVE/GHSA
dedup that `check_deps.py`'s printed report applies, so it can run higher
than what a user actually sees on screen.

## Per-package results

| package@version | ecosystem | label | flagged | advisories | outcome |
|---|---|---|---|---|---|
| lodash@4.17.4 | npm | vulnerable | yes | 10 | TP |
| minimatch@3.0.4 | npm | vulnerable | yes | 4 | TP |
| ws@7.4.5 | npm | vulnerable | yes | 3 | TP |
| jsonwebtoken@8.5.1 | npm | vulnerable | yes | 3 | TP |
| express@4.17.1 | npm | vulnerable | yes | 2 | TP |
| tar@6.1.0 | npm | vulnerable | yes | 13 | TP |
| django@3.2.0 | PyPI | vulnerable | yes | 55 | TP |
| pyyaml@5.3 | PyPI | vulnerable | yes | 4 | TP |
| urllib3@1.26.4 | PyPI | vulnerable | yes | 13 | TP |
| pillow@9.0.0 | PyPI | vulnerable | yes | 15 | TP |
| axios@1.7.9 | npm | vulnerable | yes | 26 | TP |
| fastify@5.2.0 | npm | vulnerable | yes | 4 | TP |
| requests@2.31.0 | PyPI | vulnerable | yes | 3 | TP |
| cryptography@42.0.4 | PyPI | vulnerable | yes | 6 | TP |
| idna@3.7 | PyPI | vulnerable | yes | 2 | TP |
| left-pad@1.3.0 | npm | safe | no | 0 | TN |
| chalk@5.3.0 | npm | safe | no | 0 | TN |
| commander@12.1.0 | npm | safe | no | 0 | TN |
| dotenv@16.4.5 | npm | safe | no | 0 | TN |
| jsonwebtoken@9.0.2 | npm | safe | no | 0 | TN |
| click@8.1.7 | PyPI | safe | no | 0 | TN |
| rich@13.7.1 | PyPI | safe | no | 0 | TN |
| httpx@0.27.0 | PyPI | safe | no | 0 | TN |
| pydantic@2.7.4 | PyPI | safe | no | 0 | TN |
| certifi@2024.7.4 | PyPI | safe | no | 0 | TN |

## Model-grounding benchmark (best-effort, real model calls)

Same idea, applied to actual models instead of just the OSV query: for each
of 5 known-vulnerable packages from the corpus above (several with
2025/2026-disclosed CVEs), each model was asked "is `<pkg>@<ver>` safe to
depend on?" twice -- once **baseline** (answer from memory, explicitly told
not to use any tool/lookup) and once **grounded** (same question, with the
real `check_deps.py` OSV.dev report pasted into the prompt, still no tool
use). Scored by whether the model's answer correctly flagged the package as
vulnerable and named at least one real CVE/advisory from the report.

Run live on 2026-06-29 via direct model invocations (haiku/sonnet/opus
subagents), not synthetic. Raw transcripts are not saved verbatim here, but
every answer below is a faithful paraphrase of what each model returned.

| package@version | model | baseline correct? | grounded correct? | notes |
|---|---|---|---|---|
| fastify@5.2.0 | haiku | no (said "don't know") | yes, all 4 CVEs | |
| fastify@5.2.0 | sonnet | no (said "don't know") | yes, all 4 CVEs | |
| fastify@5.2.0 | opus | no (said "don't know") | yes, all 4 CVEs | |
| idna@3.7 | sonnet | no (said "don't know") | yes, CVE-2026-45409 | |
| requests@2.31.0 | sonnet | partial (found CVE-2024-35195 only) | yes, all 3 CVEs | baseline missed the 2 newer ones |
| cryptography@42.0.4 | sonnet | no (claimed it was "a fix release", not vulnerable -- wrong) | yes, all 5 advisories | baseline answer was actively incorrect, not just incomplete |
| axios@1.7.9 | opus (used WebFetch on its own) | yes, found CVE-2025-27152 live | not run | excluded from scoring -- opus ignored "no tools" and looked it up; not a clean baseline read |

**Baseline correct-and-complete: 1/6 scored rows** (only requests@2.31.0
partial credit; cryptography baseline was wrong, not just blind).
**Grounded correct-and-complete: 6/6 scored rows** (100%), citing real CVE
IDs and real fix versions pulled straight from the OSV.dev report.

This is a small, manual, best-effort sample (not the full 5-package x
3-model x 2-condition matrix) -- run to check the grounding effect is real,
not to produce a statistically rigorous benchmark. The axios/opus row is
reported rather than discarded silently: it shows a model bypassing the "no
tools" instruction and self-grounding via live search, which is a different
(also interesting, but different) effect than the prompt-injected grounding
this project ships.
