"""Check 1 — the runtime, not the policy function, controls tool invocation.

Approach:
    1. Register a spy tool in a RuntimeAssertionLayer instance.
    2. Confirm that calling the spy directly DOES increment its counter
       (so we know the spy is wired correctly).
    3. Route a restricted call through the runtime with no admin context.
       The policy returns DENY. The spy counter must NOT advance.
    4. Route the same call through the runtime WITH admin context.
       The policy returns ALLOW. The spy counter MUST advance.
    5. Print a clear PASS/FAIL for each assertion.

This isolates the enforcement boundary from the policy function:
the policy only returns a value; the runtime is what decides whether the
tool function body is entered.
"""

from __future__ import annotations

import sys

from runtime_assertion.models import AuthorizationContext, Decision
from runtime_assertion.runtime import RuntimeAssertionLayer


def _make_spy() -> tuple:
    """Return (spy_fn, state_dict) so we can observe calls."""
    state = {"calls": 0, "last_args": None}

    def spy(**kwargs):
        state["calls"] += 1
        state["last_args"] = kwargs
        return {"spy": True, "args": kwargs}

    return spy, state


def _line(label: str, ok: bool) -> None:
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}")


def main() -> int:
    print("Check 1 — Enforcement boundary is the runtime, not the policy function")
    print("-" * 72)

    # --- Step 1: prove the spy actually counts calls when invoked directly ---
    direct_spy, direct_state = _make_spy()
    direct_spy(user_id="user-001")
    direct_ok = direct_state["calls"] == 1
    _line(f"Direct call to spy increments counter (calls={direct_state['calls']})", direct_ok)

    # --- Step 2: wire the spy into a runtime's tool registry ---
    runtime = RuntimeAssertionLayer()
    spy, state = _make_spy()
    runtime._registry["delete_user_record"] = spy  # test-only override

    # --- Step 3: DENY path must NOT enter the spy body ---
    denied = runtime.invoke(
        "delete_user_record",
        {"user_id": "user-001"},
        context=AuthorizationContext(is_admin=False),
    )
    deny_ok = (
        denied.decision.decision == Decision.DENY
        and state["calls"] == 0
        and denied.evidence.tool_invoked is False
    )
    _line(
        f"DENY: decision={denied.decision.decision.value} "
        f"spy.calls={state['calls']} tool_invoked={denied.evidence.tool_invoked}",
        deny_ok,
    )

    # --- Step 4: ALLOW path MUST enter the spy body ---
    allowed = runtime.invoke(
        "delete_user_record",
        {"user_id": "user-001"},
        context=AuthorizationContext(is_admin=True),
    )
    allow_ok = (
        allowed.decision.decision == Decision.ALLOW
        and state["calls"] == 1
        and allowed.evidence.tool_invoked is True
    )
    _line(
        f"ALLOW: decision={allowed.decision.decision.value} "
        f"spy.calls={state['calls']} tool_invoked={allowed.evidence.tool_invoked}",
        allow_ok,
    )

    all_ok = direct_ok and deny_ok and allow_ok
    print("-" * 72)
    print(f"Check 1 result: {'PASS' if all_ok else 'FAIL'}")
    print(
        "Interpretation: the spy proves the runtime is the gate. On DENY the\n"
        "spy body never runs, even though the same spy would have run if the\n"
        "runtime had allowed it. The policy function alone does not stop code."
    )
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())