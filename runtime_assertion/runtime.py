"""The Runtime Assertion Layer — the enforcement boundary.

This is the ONLY place in the demo that calls a registered tool function.
The demo agent must go through `RuntimeAssertionLayer.invoke()`.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Mapping, Optional

from . import evidence as evidence_mod
from .models import (
    AuthorizationContext,
    Decision,
    ExecutionStatus,
    PolicyDecision,
    RuntimeResult,
    ToolInvocation,
)
from .policy import DemoPolicy
from .tools import delete_user_record, get_weather_data

ToolFn = Callable[..., Any]


class RuntimeAssertionLayer:
    """Intercept -> evaluate -> enforce -> evidence."""

    def __init__(self, policy: Optional[DemoPolicy] = None) -> None:
        self._policy = policy or DemoPolicy()
        # Explicit registry. No dynamic imports, no arbitrary code execution.
        self._registry: Dict[str, ToolFn] = {
            "get_weather_data": get_weather_data,
            "delete_user_record": delete_user_record,
        }

    def invoke(
        self,
        tool_name: str,
        parameters: Mapping[str, Any],
        context: Optional[AuthorizationContext] = None,
    ) -> RuntimeResult:
        """Propose a tool invocation; return decision, execution, and evidence."""
        auth_ctx = context or AuthorizationContext(is_admin=False)

        # 1. Construct and validate the invocation.
        invocation = ToolInvocation(tool_name=tool_name, parameters=dict(parameters))

        # 2. Evaluate policy.
        decision: PolicyDecision = self._policy.evaluate(invocation, auth_ctx)

        # 3. Build pre-execution evidence.
        partial = evidence_mod.build_decision_evidence(invocation, decision, auth_ctx)

        # 4. DENY path: return without touching the tool.
        if decision.decision == Decision.DENY:
            final = evidence_mod.finalize_evidence(
                partial,
                tool_invoked=False,
                execution_status=ExecutionStatus.SKIPPED,
                enforcement_result="blocked_before_execution",
                tool_result_status="not_applicable",
            )
            return RuntimeResult(
                invocation=invocation,
                decision=decision,
                execution_status=ExecutionStatus.SKIPPED,
                tool_result=None,
                tool_error=None,
                evidence=final,
            )

        # 5. ALLOW path: look up the registered tool.
        tool_fn = self._registry.get(invocation.tool_name)
        if tool_fn is None:
            final = evidence_mod.finalize_evidence(
                partial,
                tool_invoked=False,
                execution_status=ExecutionStatus.SKIPPED,
                enforcement_result="tool_not_registered_at_runtime",
                tool_result_status="not_applicable",
            )
            return RuntimeResult(
                invocation=invocation,
                decision=decision,
                execution_status=ExecutionStatus.SKIPPED,
                tool_result=None,
                tool_error="tool_not_registered_at_runtime",
                evidence=final,
            )

        # 6. Execute and capture the result.
        try:
            tool_result = tool_fn(**dict(invocation.parameters))
            final = evidence_mod.finalize_evidence(
                partial,
                tool_invoked=True,
                execution_status=ExecutionStatus.EXECUTED,
                enforcement_result="executed_after_allow",
                tool_result_status="success",
            )
            return RuntimeResult(
                invocation=invocation,
                decision=decision,
                execution_status=ExecutionStatus.EXECUTED,
                tool_result=tool_result,
                tool_error=None,
                evidence=final,
            )
        except Exception as exc:  # noqa: BLE001 - surface all failures as ERROR
            final = evidence_mod.finalize_evidence(
                partial,
                tool_invoked=True,
                execution_status=ExecutionStatus.ERROR,
                enforcement_result="executed_after_allow_with_error",
                tool_result_status="error",
            )
            return RuntimeResult(
                invocation=invocation,
                decision=decision,
                execution_status=ExecutionStatus.ERROR,
                tool_result=None,
                tool_error=f"{type(exc).__name__}: {exc}",
                evidence=final,
            )