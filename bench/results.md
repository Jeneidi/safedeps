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
