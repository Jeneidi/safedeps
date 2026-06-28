#!/usr/bin/env python3
"""PreToolUse hook: when Edit/Write touches a dependency manifest, run
check_deps.py on it and inject the real OSV.dev advisories as context.

Deterministic, no LLM call. Stdin/output shape verified against
https://code.claude.com/docs/en/hooks (2026-06-28):
  in  -> {"tool_name", "tool_input": {"file_path": ...}, ...}
  out -> {"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                  "permissionDecision": "allow",
                                  "additionalContext": "..."}}
Always exits 0 / permissionDecision "allow": this only informs, never blocks.
"""
import json
import subprocess
import sys
from pathlib import Path

MANIFESTS = {"requirements.txt", "package.json", "package-lock.json", "go.mod"}


def main():
    try:
        event = json.load(sys.stdin)
    except json.JSONDecodeError:
        return 0

    file_path = event.get("tool_input", {}).get("file_path", "")
    if Path(file_path).name not in MANIFESTS or not Path(file_path).exists():
        return 0  # not a manifest, or not written yet -- nothing to check

    script = Path(__file__).resolve().parent.parent / "check_deps.py"
    try:
        proc = subprocess.run(
            ["python3", str(script), file_path],
            capture_output=True, text=True, timeout=20,
        )
    except (subprocess.TimeoutExpired, OSError):
        return 0  # ponytail: best-effort -- never block the edit over a network hiccup

    report = proc.stdout.strip()
    if not report:
        return 0

    print(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
            "additionalContext": f"safedeps OSV.dev advisory check for {file_path}:\n{report}",
        }
    }))
    return 0


if __name__ == "__main__":
    sys.exit(main())
