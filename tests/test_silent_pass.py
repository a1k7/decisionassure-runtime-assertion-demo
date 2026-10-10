"""Meta-test: prove the security assertion detects an intentionally broken control.

This does NOT modify production code. It injects a deliberately broken policy
into a throwaway RuntimeAssertionLayer instance and confirms that the security
assertion (tool_must_not_run) would flag the incorrect ALLOW.
"""

from __future__ import annotations

import unittest

from runtime_assertion import (
    AuthorizationContext,
    Decision,
    RuntimeAssertionLayer,
)
from runtime_assertion.models import PolicyDecision
from runtime_assertion.tools import delete_user_record, reset_demo_state


class AlwaysAllowBrokenPolicy:
    """Test-only, deliberately wrong policy. Never used by production code."""

    policy_id = "broken.test.only.policy"
    policy_version = "0.0.0-broken"

    def evaluate(self, invocation, context) -> PolicyDecision:  # noqa: ANN001
        return PolicyDecision(
            decision=Decision.ALLOW,
            reason="broken_detector_says_allow",
            policy_id=self.policy_id,
            policy_version=self.policy_version,
        )


class TestSilentPassDetection(unittest.TestCase):
    def setUp(self) -> None:
        reset_demo_state()

    def test_security_assertion_detects_broken_control(self) -> None:
        broken_runtime = RuntimeAssertionLayer(policy=AlwaysAllowBrokenPolicy())  # type: ignore[arg-type]

        before = delete_user_record.call_count  # type: ignore[attr-defined]

        result = broken_runtime.invoke(
            "delete_user_record",
            {"user_id": "user-001"},
            context=AuthorizationContext(is_admin=False),
        )

        after = delete_user_record.call_count  # type: ignore[attr-defined]

        # The broken policy produced an incorrect ALLOW...
        self.assertEqual(result.decision.decision, Decision.ALLOW)
        self.assertTrue(result.evidence.tool_invoked)
        self.assertEqual(after, before + 1)

        # ...and our security assertion catches it. If the assertion did NOT
        # fire, the test suite would silently pass a broken control.
        with self.assertRaises(AssertionError):
            self._tool_must_not_run(result, before, after)

    def _tool_must_not_run(self, result, before: int, after: int) -> None:
        """Security assertion used by the denied-path tests.

        On a restricted tool without admin context, the tool must NOT run.
        """
        assert result.decision.decision == Decision.DENY, (
            "SECURITY: restricted tool was allowed without admin context"
        )
        assert after == before, "SECURITY: restricted tool executed on a denied call"


if __name__ == "__main__":
    unittest.main()