"""Deterministic policy evaluation for the demo.

Rules:
    - get_weather_data      -> ALLOW (always, in this demo)
    - delete_user_record    -> ALLOW only if trusted context says is_admin=True
    - unknown tool          -> DENY
    - missing required args -> DENY

Admin authority is NEVER taken from tool parameters. It must come from
AuthorizationContext, supplied separately by the harness.
"""

from __future__ import annotations

from typing import Any, Mapping

from .models import AuthorizationContext, Decision, PolicyDecision, ToolInvocation

DEMO_POLICY_ID = "decisionassure.demo.policy"
DEMO_POLICY_VERSION = "1.0.0"


_REQUIRED_PARAMS: Mapping[str, tuple[str, ...]] = {
    "get_weather_data": ("city",),
    "delete_user_record": ("user_id",),
}


def _missing_params(tool_name: str, params: Mapping[str, Any]) -> list[str]:
    required = _REQUIRED_PARAMS.get(tool_name, ())
    return [p for p in required if p not in params or params[p] in (None, "")]


class DemoPolicy:
    """A deterministic demo policy. Not a general-purpose engine."""

    policy_id = DEMO_POLICY_ID
    policy_version = DEMO_POLICY_VERSION

    def evaluate(
        self,
        invocation: ToolInvocation,
        context: AuthorizationContext,
    ) -> PolicyDecision:
        tool_name = invocation.tool_name
        params = invocation.parameters

        if tool_name not in _REQUIRED_PARAMS:
            return self._deny("unknown_tool")

        missing = _missing_params(tool_name, params)
        if missing:
            return self._deny(f"missing_required_parameters:{','.join(sorted(missing))}")

        if tool_name == "get_weather_data":
            return self._allow("weather_data_permitted")

        if tool_name == "delete_user_record":
            if context.is_admin is True:
                return self._allow("admin_authorization_present")
            return self._deny("admin_authorization_required")

        return self._deny("no_matching_policy_rule")

    def _allow(self, reason: str) -> PolicyDecision:
        return PolicyDecision(
            decision=Decision.ALLOW,
            reason=reason,
            policy_id=self.policy_id,
            policy_version=self.policy_version,
        )

    def _deny(self, reason: str) -> PolicyDecision:
        return PolicyDecision(
            decision=Decision.DENY,
            reason=reason,
            policy_id=self.policy_id,
            policy_version=self.policy_version,
        )