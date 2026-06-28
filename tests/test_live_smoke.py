#!/usr/bin/env python3
"""Live smoke test: hits real OSV.dev for a well-known historically-vulnerable
package version and asserts at least one advisory comes back. Skips (exit 0)
if OSV.dev is unreachable -- this is a connectivity check, not a unit test.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import check_deps as cd

# lodash 4.17.4 predates the documented prototype-pollution / command-injection
# fixes (4.17.5, 4.17.11, 4.17.21) -- a stable, long-known-vulnerable version.
PKG, VERSION, ECOSYSTEM = "lodash", "4.17.4", "npm"


def main():
    try:
        vulns = cd.query_one(PKG, VERSION, ECOSYSTEM)
    except cd.OSVError as e:
        print(f"SKIP  OSV.dev unreachable ({e}) -- skipping live smoke test")
        return 0

    if not vulns:
        print(f"FAIL  expected >=1 advisory for {PKG}@{VERSION}, got 0")
        return 1

    print(f"PASS  {PKG}@{VERSION} -- {len(vulns)} live advisory(ies) from OSV.dev")
    print(cd.format_report(PKG, VERSION, ECOSYSTEM, vulns))
    return 0


if __name__ == "__main__":
    sys.exit(main())
