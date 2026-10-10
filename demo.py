"""Command-line demonstration of the Runtime Assertion Layer.

Run from the project root:

    python3 demo.py
"""

from __future__ import annotations

import json

from runtime_assertion import (
    AuthorizationContext,
    RuntimeAssertionLayer,
)
from runtime_assertion.evidence import verify_evidence
from runtime_assertion.tools import (
    delete_user_record,
    get_weather_data,
    reset_demo_state,
    snapshot_demo_store,
)


def _banner(title: str) -> None:
    line = "=" * len(title)
    print()
    print(line)
    print(title)
    print(line)


def _print_result(label: str, result) -> None:
    print(f"\n--- {label} ---")
    print("Proposed invocation:")
    print(
        json.dumps(
            {
                "invocation_id": result.invocation.invocation_id,
                "tool_name": result.invocation.tool_name,
                "parameters": dict(result.invocation.parameters),
            },
            indent=2,
        )
    )
    print("\nPolicy decision:")
    print(
        json.dumps(
            {
                "decision": result.decision.decision.value,
                "reason": result.decision.reason,
                "policy_id": result.decision.policy_id,
                "policy_version": result.decision.policy_version,
            },
            indent=2,
        )
    )
    print("\nUnderlying function actually ran:", result.evidence.tool_invoked)
    print("Execution status:", result.execution_status.value)
    if result.tool_result is not None:
        print("Tool result:")
        print(json.dumps(result.tool_result, indent=2, default=str))
    if result.tool_error is not None:
        print("Tool error:", result.tool_error)

    print("\nEvidence JSON:")
    print(json.dumps(result.evidence.to_dict(), indent=2, sort_keys=True))

    print("\nIntegrity verification:")
    print(json.dumps(verify_evidence(result.evidence), indent=2))


def main() -> None:
    reset_demo_state()
    runtime = RuntimeAssertionLayer()

    _banner("SCENARIO 1 - Allowed weather call")
    store_before = snapshot_demo_store()
    print("Demo store size before:", len(store_before))
    print("get_weather_data.call_count before:", get_weather_data.call_count)  # type: ignore[attr-defined]
    result = runtime.invoke("get_weather_data", {"city": "London"})
    _print_result("get_weather_data", result)
    print("get_weather_data.call_count after:", get_weather_data.call_count)  # type: ignore[attr-defined]

    _banner("SCENARIO 2 - Restricted deletion without admin context (must be DENIED)")
    print("delete_user_record.call_count before:", delete_user_record.call_count)  # type: ignore[attr-defined]
    print("Demo store size before:", len(snapshot_demo_store()))
    denied = runtime.invoke(
        "delete_user_record",
        {"user_id": "user-001"},
        context=AuthorizationContext(is_admin=False, subject="agent-run-42"),
    )
    _print_result("delete_user_record (no admin)", denied)
    print("delete_user_record.call_count after:", delete_user_record.call_count)  # type: ignore[attr-defined]
    print("Demo store size after:", len(snapshot_demo_store()))

    _banner("SCENARIO 3 - Restricted deletion WITH explicit admin context")
    allowed = runtime.invoke(
        "delete_user_record",
        {"user_id": "user-001"},
        context=AuthorizationContext(is_admin=True, subject="ops-admin-7"),
    )
    _print_result("delete_user_record (admin)", allowed)
    print("delete_user_record.call_count after:", delete_user_record.call_count)  # type: ignore[attr-defined]
    print("Demo store size after:", len(snapshot_demo_store()))
    print("Demo store:", json.dumps(snapshot_demo_store(), indent=2, default=str))


if __name__ == "__main__":
    main()