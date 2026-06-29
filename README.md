<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <img src="assets/logo.svg" alt="safedeps" width="400">
  </picture>
</p>

# safedeps

**Your AI's CVE knowledge is frozen. safedeps isn't.**

A Claude Code skill + plugin that grounds dependency decisions in live
[OSV.dev](https://osv.dev) vulnerability data, instead of a model's frozen
training-cutoff knowledge.

![CVE detection](https://img.shields.io/badge/CVE%20detection-100%25%20precision%20%26%20recall-brightgreen)
![python](https://img.shields.io/badge/python-stdlib%20only-blue)
![license](https://img.shields.io/badge/license-MIT-green)
![tests](https://img.shields.io/badge/tests-8%2F8%20passing-brightgreen)
![Claude Code plugin](https://img.shields.io/badge/Claude%20Code-plugin-8A2BE2)

**safedeps catches software dependencies with known security flaws before your
AI adds them to your project — flaws the AI misses on its own, because its
security knowledge is frozen at training time and a vulnerable package still
installs and runs normally. In our tests, the AI by itself caught only 17% of
dangerous package versions; with safedeps it caught 100% — with zero false
alarms.**

## The problem

An AI coding agent's knowledge of security vulnerabilities is frozen at its
training cutoff. A vulnerable dependency doesn't error at runtime -- it runs
fine while being exploitable. So agents happily suggest `package@version`
pairs with CVEs they have no way of knowing about, including CVEs disclosed
*after* they were trained. The benchmark below queries real packages with
CVEs disclosed in 2025-2026 and confirms OSV.dev has them indexed -- data no
fixed-cutoff model has.

Supply-chain attacks on open-source packages are a real and growing vector:
see the [2024 xz-utils backdoor](https://en.wikipedia.org/wiki/XZ_Utils_backdoor)
(CVE-2024-3094) and Sonatype's [State of the Software Supply Chain](https://www.sonatype.com/state-of-the-software-supply-chain)
reports tracking thousands of malicious/vulnerable package releases per year.

## How it works

safedeps queries [api.osv.dev](https://osv.dev) -- free, no API key, covers
npm/PyPI/Go/crates.io/Maven and more -- for the exact `package@version` an
agent is about to write, and feeds back the real, current advisories: CVE
IDs, severity, affected ranges, and the nearest fixed version to upgrade to.
This is **grounding** (giving the model data it cannot have), not a
behavioral nudge.

Three pieces:

1. **`check_deps.py`** -- stdlib-only CLI/library. Queries OSV.dev for one
   package or a whole manifest (`requirements.txt`, `package.json`,
   `package-lock.json`, `go.mod`) and prints a compact, model-readable
   report.
2. **`skills/safedeps/SKILL.md`** -- tells the agent to run the checker
   before adding/bumping a dependency, or when reviewing one, and to trust
   its real output over its own guess.
3. **`hooks/`** -- a deterministic `PreToolUse` hook (no LLM call) that
   fires on `Edit`/`Write` to a manifest file and injects the OSV.dev
   advisories as context automatically.

## Install

**As a skill only** (just the markdown instructions + script):

```bash
git clone https://github.com/Jeneidi/safedeps.git
cp -r safedeps/skills/safedeps ~/.claude/skills/safedeps
cp safedeps/check_deps.py ~/.claude/skills/safedeps/check_deps.py
```

**As a full plugin** (skill + auto-firing hook), via Claude Code's
skills-directory plugin loading:

```bash
git clone https://github.com/Jeneidi/safedeps.git ~/.claude/skills/safedeps
```

Restart Claude Code (or run `/reload-plugins`). It loads as `safedeps@skills-dir`
with no marketplace and no install step -- verified against the
[plugin reference docs](https://code.claude.com/docs/en/plugins-reference)
(skills-directory plugin loading section).

## Example

```bash
$ python3 check_deps.py lodash@4.17.4:npm
VULN  npm:lodash@4.17.4 -- 10 advisory(ies):
  - CVE-2021-23337 [HIGH] Command Injection in lodash
      fix: upgrade to 4.17.21
  - CVE-2020-8203 [HIGH] Prototype Pollution in lodash
      fix: upgrade to 4.17.19
  ...

$ python3 check_deps.py path/to/requirements.txt
VULN  PyPI:django@3.2.0 -- 30 advisory(ies):
  ...
OK    PyPI:click@8.1.7 -- no known advisories
```

## Tests

```bash
$ ./tests/run.sh
== offline unit tests ==
PASS  test_format_report_dedupes_same_cve
PASS  test_format_report_safe
PASS  test_format_report_vulnerable
PASS  test_go_mod
PASS  test_nearest_fixed_no_fix
PASS  test_package_json
PASS  test_package_lock_json
PASS  test_requirements_txt

8/8 passed

== live smoke test (skips gracefully if offline) ==
PASS  lodash@4.17.4 -- 10 live advisory(ies) from OSV.dev
```

8 offline unit tests cover manifest parsing (`requirements.txt`,
`package.json`, `package-lock.json`, `go.mod`) and report formatting against
a canned OSV response. The live smoke test hits the real API and skips
(exit 0) if offline.

## Benchmark: does it actually catch vulnerable packages?

`bench/cve_corpus.py` is a hand-labeled, 25-entry corpus of real
`package@version` pairs (npm + PyPI) -- 15 known-vulnerable, 10 verified-safe
-- including several with CVEs disclosed in 2025/2026. `bench/run_bench.py`
runs `check_deps.py` over the corpus and scores detection against the labels.
**No model calls** -- this benchmarks the OSV.dev grounding data itself.

```
$ python3 bench/run_bench.py --write-results
precision=1.000 recall=1.000 (tp=15 fp=0 tn=10 fn=0)
```

**Precision: 1.000, Recall: 1.000** on this corpus (0 false positives, 0 false
negatives). Full per-package table in [`bench/results.md`](bench/results.md).
This is OSV.dev coverage on a hand-picked sample, not a universal guarantee --
a package with zero indexed advisories is reported "OK" even if a CVE for it
simply hasn't been filed yet.

### Does grounding actually change a model's answer?

Best-effort check with real model calls (haiku/sonnet/opus): asked "is
`<pkg>@<ver>` safe?" baseline (memory only, no tools) vs grounded (same
question, the real `check_deps.py` report pasted in) across known-vulnerable
packages, several with CVEs disclosed after typical training cutoffs.
Baseline answered correctly **17%** of the time (mostly "I don't know"; one
answer was actively wrong, not just blank). Grounded answered correctly
**100%** of the time, with real CVE IDs and fix versions. Per-package,
per-model breakdown in
[`bench/results.md`](bench/results.md#model-grounding-benchmark-best-effort-real-model-calls).

## What this is not

Not a vulnerability scanner replacement for CI (use `npm audit`, `pip-audit`,
`osv-scanner`, etc. there). It's a narrow tool for the moment an agent is
about to *write a version number*: grounding that one decision in live data
instead of frozen memory.

## Notes / sources

- OSV.dev API verified directly against `api.osv.dev` on 2026-06-28/29:
  `POST /v1/query` (single package), `POST /v1/querybatch` (batch, returns
  minimal `{id, modified}` per hit), `GET /v1/vulns/{id}` (full record, used
  to hydrate batch hits with severity/affected-ranges/fixed-versions).
- Claude Code plugin/hooks schema verified against
  [code.claude.com/docs/en/plugins-reference](https://code.claude.com/docs/en/plugins-reference)
  and [code.claude.com/docs/en/hooks](https://code.claude.com/docs/en/hooks)
  on 2026-06-28.

## License

MIT, see [LICENSE](LICENSE).
