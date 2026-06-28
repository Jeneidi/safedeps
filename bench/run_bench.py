#!/usr/bin/env python3
"""Run check_deps.py's OSV.dev lookup over bench/cve_corpus.py and score
precision/recall against the hand-verified labels. No model calls -- this
benchmarks the grounding data source itself, not an LLM.

Usage: python3 bench/run_bench.py [--write-results]
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import check_deps as cd
from cve_corpus import CORPUS


def run():
    pkgs = [(c["name"], c["version"], c["ecosystem"]) for c in CORPUS]
    try:
        results = cd.query_batch(pkgs)
    except cd.OSVError as e:
        print(f"OSV.dev unreachable ({e}) -- benchmark PENDING, not run.")
        return None

    rows = []
    tp = fp = tn = fn = 0
    for c in CORPUS:
        key = (c["name"], c["version"], c["ecosystem"])
        vulns = results.get(key, [])
        flagged = bool(vulns)
        expected = c["label"] == "vulnerable"
        if flagged and expected:
            tp += 1
            outcome = "TP"
        elif flagged and not expected:
            fp += 1
            outcome = "FP"
        elif not flagged and expected:
            fn += 1
            outcome = "FN"
        else:
            tn += 1
            outcome = "TN"
        rows.append({**c, "flagged": flagged, "n_advisories": len(vulns), "outcome": outcome})

    precision = tp / (tp + fp) if (tp + fp) else float("nan")
    recall = tp / (tp + fn) if (tp + fn) else float("nan")
    return {"rows": rows, "tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "precision": precision, "recall": recall}


def render_markdown(stats):
    lines = [
        "# safedeps benchmark results",
        "",
        "Model-free benchmark: runs `check_deps.py` (live OSV.dev queries) over a",
        f"{len(stats['rows'])}-package hand-labeled corpus (`bench/cve_corpus.py`) and scores",
        "detection against the labels. No LLM involved -- this measures the grounding",
        "data source itself.",
        "",
        f"**Precision: {stats['precision']:.3f}**  (TP={stats['tp']}, FP={stats['fp']})",
        f"**Recall: {stats['recall']:.3f}**  (TP={stats['tp']}, FN={stats['fn']})",
        f"True negatives: {stats['tn']}",
        "",
        "`advisories` below is the raw OSV.dev hit count before the CVE/GHSA",
        "dedup that `check_deps.py`'s printed report applies, so it can run higher",
        "than what a user actually sees on screen.",
        "",
        "## Per-package results",
        "",
        "| package@version | ecosystem | label | flagged | advisories | outcome |",
        "|---|---|---|---|---|---|",
    ]
    for r in stats["rows"]:
        lines.append(
            f"| {r['name']}@{r['version']} | {r['ecosystem']} | {r['label']} | "
            f"{'yes' if r['flagged'] else 'no'} | {r['n_advisories']} | {r['outcome']} |"
        )
    lines.append("")
    return "\n".join(lines)


def main():
    stats = run()
    if stats is None:
        Path(__file__).resolve().parent.joinpath("results.md").write_text(
            "# safedeps benchmark results\n\nPENDING -- OSV.dev was unreachable when this was last run.\n"
        )
        return 1

    print(f"precision={stats['precision']:.3f} recall={stats['recall']:.3f} "
          f"(tp={stats['tp']} fp={stats['fp']} tn={stats['tn']} fn={stats['fn']})")
    for r in stats["rows"]:
        print(f"  {r['outcome']:3} {r['ecosystem']}:{r['name']}@{r['version']} "
              f"(label={r['label']}, {r['n_advisories']} advisories)")

    if "--write-results" in sys.argv:
        out = Path(__file__).resolve().parent / "results.md"
        out.write_text(render_markdown(stats))
        print(f"\nwrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
