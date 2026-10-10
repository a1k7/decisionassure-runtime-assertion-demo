"""Run all four verification checks in sequence and print a summary."""

from __future__ import annotations

import importlib
import sys

CHECKS = [
    ("checks.check_1_enforcement_boundary", "Check 1 — Enforcement boundary"),
    ("checks.check_2_evidence_tamper", "Check 2 — Evidence tamper detection"),
    ("checks.check_3_silent_pass", "Check 3 — Silent-pass meta-test"),
    ("checks.check_4_scope_boundary", "Check 4 — Scope boundary"),
]


def main() -> int:
    overall = 0
    for module_name, label in CHECKS:
        print()
        print("#" * 72)
        print(f"# {label}")
        print("#" * 72)
        module = importlib.import_module(module_name)
        rc = module.main() if hasattr(module, "main") else 0
        overall = max(overall, rc)
    print()
    print("=" * 72)
    print("All checks finished. Overall exit code:", overall)
    print("=" * 72)
    return overall


if __name__ == "__main__":
    sys.exit(main())