"""Allowed path: policy permits, tool runs, evidence is intact."""

from __future__ import annotations

import unittest

from runtime_assertion import (
    AuthorizationContext,
    Decision,
    ExecutionStatus,
    RuntimeAssertionLayer,
)
from runtime_assertion.evidence import verify_evidence
from runtime_assertion.policy import DEMO_POLICY_ID, DEMO_POLICY_VERSION
from runtime_assertion.tools import get_weather_data, reset_demo_state


class TestAllowedExecution(unittest.TestCase):
    def setUp(self) -> None:
        reset_demo_state()
        self.runtime = RuntimeAssertionLayer()

    def test_weather_call_is_allowed_and_executes(self) -> None:
        before = get_weather_data.call_count  # type: ignore[attr-defined]
        result = self.runtime.invoke(
            "get_weather_data",
            {"city": "London"},
            context=AuthorizationContext(is_admin=False),
        )
        after = get_weather_data.call_count  # type: ignore[attr-defined]

        self.assertEqual(result.decision.decision, Decision.ALLOW)
        self.assertEqual(result.execution_status, ExecutionStatus.EXECUTED)
        self.assertTrue(result.was_executed)
        self.assertEqual(after, before + 1, "weather tool must actually run")
        self.assertIsNotNone(result.tool_result)
        self.assertEqual(result.tool_result["city"], "London")
        self.assertEqual(result.tool_result["source"], "mock")

    def test_evidence_carries_invocation_id_and_policy_identity(self) -> None:
        result = self.runtime.invoke("get_weather_data", {"city": "Paris"})
        ev = result.evidence

        self.assertEqual(ev.invocation_id, result.invocation.invocation_id)
        self.assertEqual(ev.policy_id, DEMO_POLICY_ID)
        self.assertEqual(ev.policy_version, DEMO_POLICY_VERSION)
        self.assertEqual(ev.decision, Decision.ALLOW.value)
        self.assertTrue(ev.tool_invoked)
        self.assertEqual(ev.tool_result_status, "success")
        self.assertEqual(ev.integrity_algorithm, "sha256")

    def test_evidence_integrity_verification_succeeds(self) -> None:
        result = self.runtime.invoke("get_weather_data", {"city": "Berlin"})
        verification = verify_evidence(result.evidence)
        self.assertTrue(verification["ok"], msg=verification["errors"])
        self.assertTrue(verification["invocation_digest_ok"])
        self.assertTrue(verification["decision_digest_ok"])
        self.assertTrue(verification["evidence_digest_ok"])


if __name__ == "__main__":
    unittest.main()