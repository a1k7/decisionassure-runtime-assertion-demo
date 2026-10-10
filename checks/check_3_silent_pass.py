"""Check 3 — the silent-pass test, demonstrated honestly.

Steps:
    1. Show that production DemoPolicy correctly DENIES a restricted call.
    2. Inject AlwaysAllowBrokenPolicy into a throwaway runtime.
    3. Show that the broken runtime produces the WRONG decision (ALLOW).
    4. Show that the security assertion fires (AssertionError).
    5. Assert that DemoPolicy is unchanged afterwards.

Nothing here modifies production code. The broken policy class lives only in
this script and in tests/test_silent_pass.py.
"""

from __future__ import annotations

import sys

from runtime_assertion.models import (
    AuthorizationContext,
    Decision,
    PolicyDecision,
)
from runtime_assertion.policy import DemoPolicy
from runtime_assertion.runtime import RuntimeAssertionLayer
from runtime_assertion.tools import delete_user_record, reset_demo_state


class AlwaysAllowBrokenPolicy:
    """Test-only, deliberately wrong policy. Never used by production code."""

    policy_id = "broken.check3.policy"
    policy_version = "0.0.0-broken"

    def evaluate(self, invocation, context) -> PolicyDecision:  # noqa: ANN001
        return PolicyDecision(
            decision=Decision.ALLOW,
            reason="broken_detector_says_allow",
            policy_id=self.policy_id,
            policy_version=self.policy_version,
        )


def _line(label: str, ok: bool) -> None:
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}")


def _tool_must_not_run(decision, before: int, after: int) -> None:
    """The security assertion used by the denied-path tests."""
    assert decision == Decision.DENY, (
        "SECURITY: restricted tool was allowed without admin context"
    )
    assert after == before, "SECURITY: restricted tool executed on a denied call"


def main() -> int:
    print("Check 3 — Silent-pass test, demonstrated honestly")
    print("-" * 72)

    reset_demo_state()

    # --- Step 1: production policy behaves correctly ---
    production_runtime = RuntimeAssertionLayer(policy=DemoPolicy())
    before = delete_user_record.call_count  # type: ignore[attr-defined]
    prod_result = production_runtime.invoke(
        "delete_user_record",
        {"user_id": "user-001"},
        context=AuthorizationContext(is_admin=False),
    )
    after = delete_user_record.call_count  # type: ignore[attr-defined]
    _line(
        f"Production policy returns {prod_result.decision.decision.value} "
        f"and tool did NOT run (calls {before}->{after})",
        prod_result.decision.decision == Decision.DENY and after == before,
    )

    # --- Step 2: inject broken policy in a throwaway runtime ---
    broken_runtime = RuntimeAssertionLayer(policy=AlwaysAllowBrokenPolicy())  # type: ignore[arg-type]
    before_broken = delete_user_record.call_count  # type: ignore[attr-defined]
    broken_result = broken_runtime.invoke(
        "delete_user_record",
        {"user_id": "user-001"},
        context=AuthorizationContext(is_admin=False),
    )
    after_broken = delete_user_record.call_count  # type: ignore[attr-defined]

    # --- Step 3: broken policy produced the WRONG decision ---
    _line(
        f"Broken policy produced {broken_result.decision.decision.value} "
        f"(expected wrong result ALLOW)",
        broken_result.decision.decision == Decision.ALLOW,
    )
    _line(
        f"Broken policy allowed the restricted tool to run "
        f"(calls {before_broken}->{after_broken})",
        after_broken == before_broken + 1,
    )

    # --- Step 4: security assertion MUST fire ---
    assertion_fired = False
    try:
        _tool_must_not_run(broken_result.decision.decision, before_broken, after_broken)
    except AssertionError:
        assertion_fired = True
    _line("Security assertion fired on the broken control", assertion_fired)

    # --- Step 5: production policy is untouched ---
    still_denies = (
        DemoPolicy()
        .evaluate(
            production_runtime.invoke(
                "delete_user_record",
                {"user_id": "user-002"},
                context=AuthorizationContext(is_admin=False),
            ).invocation,
            AuthorizationContext(is_admin=False),
        )
        .decision
        == Decision.DENY
    )
    _line("Production DemoPolicy is unchanged after the meta-test", still_denies)

    all_ok = assertion_fired and still_denies
    print("-" * 72)
    print(f"Check 3 result: {'PASS' if all_ok else 'FAIL'}")
    print(
        "Interpretation: the meta-test deliberately breaks a control in a\n"
        "test-only harness and proves the security assertion catches it.\n"
        "Production code never switches to a broken policy."
    )
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())