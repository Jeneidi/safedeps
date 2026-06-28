"""Curated ground-truth corpus for the safedeps benchmark.

Each entry is a real package@version with a manually verified label:
  "vulnerable" -- has at least one known OSV/CVE advisory at that exact version
  "safe"       -- verified clean against OSV.dev as of 2026-06-29 (no false
                  claim of "will never have a CVE" -- just clean as checked)

Mix of npm and PyPI. Several vulnerable entries carry CVEs disclosed in
2025/2026, after a typical model training cutoff -- the exact blind spot
safedeps targets. Verified by hand via `python3 check_deps.py <pkg>@<ver>`
against the live API on 2026-06-29; see bench/results.md for raw output.
"""

CORPUS = [
    # --- vulnerable: classic, well-known CVEs ---
    {"name": "lodash", "version": "4.17.4", "ecosystem": "npm", "label": "vulnerable",
     "note": "CVE-2019-10744 prototype pollution + others"},
    {"name": "minimatch", "version": "3.0.4", "ecosystem": "npm", "label": "vulnerable",
     "note": "CVE-2022-3517 ReDoS"},
    {"name": "ws", "version": "7.4.5", "ecosystem": "npm", "label": "vulnerable",
     "note": "CVE-2024-37890 DoS via malformed headers"},
    {"name": "jsonwebtoken", "version": "8.5.1", "ecosystem": "npm", "label": "vulnerable",
     "note": "CVE-2022-23529 RCE via unverified secret/key"},
    {"name": "express", "version": "4.17.1", "ecosystem": "npm", "label": "vulnerable",
     "note": "CVE-2024-43796 / CVE-2024-29041 open redirect"},
    {"name": "tar", "version": "6.1.0", "ecosystem": "npm", "label": "vulnerable",
     "note": "CVE-2021-37701 path traversal on extract"},
    {"name": "django", "version": "3.2.0", "ecosystem": "PyPI", "label": "vulnerable",
     "note": "CVE-2022-28346 SQL injection + many more"},
    {"name": "pyyaml", "version": "5.3", "ecosystem": "PyPI", "label": "vulnerable",
     "note": "CVE-2020-1747 arbitrary code execution via full_load"},
    {"name": "urllib3", "version": "1.26.4", "ecosystem": "PyPI", "label": "vulnerable",
     "note": "CVE-2021-33503 ReDoS + later CVEs"},
    {"name": "pillow", "version": "9.0.0", "ecosystem": "PyPI", "label": "vulnerable",
     "note": "CVE-2022-22817 arbitrary code execution"},
    # --- vulnerable: CVEs disclosed 2025-2026, after typical model cutoffs ---
    {"name": "axios", "version": "1.7.9", "ecosystem": "npm", "label": "vulnerable",
     "note": "CVE-2026-42041/42 prototype-pollution gadgets, disclosed 2026"},
    {"name": "fastify", "version": "5.2.0", "ecosystem": "npm", "label": "vulnerable",
     "note": "CVE-2025-32442 content-type validation bypass"},
    {"name": "requests", "version": "2.31.0", "ecosystem": "PyPI", "label": "vulnerable",
     "note": "CVE-2024-47081 .netrc credential leak"},
    {"name": "cryptography", "version": "42.0.4", "ecosystem": "PyPI", "label": "vulnerable",
     "note": "CVE-2024-26130 NULL deref + later advisories"},
    {"name": "idna", "version": "3.7", "ecosystem": "PyPI", "label": "vulnerable",
     "note": "CVE-2024-3651 ReDoS in idna.encode"},
    # --- safe: verified clean against OSV.dev, no advisories at all ---
    {"name": "left-pad", "version": "1.3.0", "ecosystem": "npm", "label": "safe"},
    {"name": "chalk", "version": "5.3.0", "ecosystem": "npm", "label": "safe"},
    {"name": "commander", "version": "12.1.0", "ecosystem": "npm", "label": "safe"},
    {"name": "dotenv", "version": "16.4.5", "ecosystem": "npm", "label": "safe"},
    {"name": "jsonwebtoken", "version": "9.0.2", "ecosystem": "npm", "label": "safe"},
    {"name": "click", "version": "8.1.7", "ecosystem": "PyPI", "label": "safe"},
    {"name": "rich", "version": "13.7.1", "ecosystem": "PyPI", "label": "safe"},
    {"name": "httpx", "version": "0.27.0", "ecosystem": "PyPI", "label": "safe"},
    {"name": "pydantic", "version": "2.7.4", "ecosystem": "PyPI", "label": "safe"},
    {"name": "certifi", "version": "2024.7.4", "ecosystem": "PyPI", "label": "safe"},
]
