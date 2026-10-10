"""Evidence integrity: unmodified passes, tampering fails, chain is linked."""

from __future__ import annotations

import unittest
from dataclasses import replace

from runtime_assertion import (
    AuthorizationContext,
    Decision,
    RuntimeAssertionLayer,
)
from runtime_assertion.evidence import (
    compute_decision_digest,
    compute_invocation_digest,
    verify_evidence,
)
from runtime_assertion.tools import reset_demo_state


class TestEvidenceIntegrity(unittest.TestCase):
    def setUp(self) -> None:
        reset_demo_state()
        self.runtime = RuntimeAssertionLayer()

    def _allowed_evidence(self):
        return self.runtime.invoke("get_weather_data", {"city": "Rome"}).evidence

    def _denied_evidence(self):
        return self.runtime.invoke(
            "delete_user_record",
            {"user_id": "user-001"},
            context=AuthorizationContext(is_admin=False),
        ).evidence

    def test_unmodified_evidence_passes_verification(self) -> None:
        ev = self._allowed_evidence()
        self.assertTrue(verify_evidence(ev)["ok"])

    def test_tampering_with_tool_name_fails_verification(self) -> None:
        ev = self._allowed_evidence()
        tampered = replace(ev, tool_name="evil_tool")
        self.assertFalse(verify_evidence(tampered)["ok"])

    def test_tampering_with_policy_version_fails_verification(self) -> None:
        ev = self._allowed_evidence()
        tampered = replace(ev, policy_version="9.9.9")
        self.assertFalse(verify_evidence(tampered)["ok"])

    def test_tampering_with_decision_fails_verification(self) -> None:
        ev = self._denied_evidence()
        tampered = replace(ev, decision=Decision.ALLOW.value)
        self.assertFalse(verify_evidence(tampered)["ok"])

    def test_tampering_with_parameters_digest_fails_verification(self) -> None:
        ev = self._allowed_evidence()
        tampered = replace(ev, parameters_digest="0" * 64)
        self.assertFalse(verify_evidence(tampered)["ok"])

    def test_invocation_and_decision_digests_are_correctly_linked(self) -> None:
        ev = self._allowed_evidence()

        expected_invocation_digest = compute_invocation_digest(
            invocation_id=ev.invocation_id,
            tool_name=ev.tool_name,
            params_digest=ev.parameters_digest,
        )
        self.assertEqual(ev.invocation_digest, expected_invocation_digest)

        expected_decision_digest = compute_decision_digest(
            invocation_digest=ev.invocation_digest,
            policy_id=ev.policy_id,
            policy_version=ev.policy_version,
            authorization_context=ev.authorization_context,
            decision=ev.decision,
            decision_reason=ev.decision_reason,
        )
        self.assertEqual(ev.decision_digest, expected_decision_digest)

    def test_denied_is_distinguishable_from_permitted(self) -> None:
        allowed = self._allowed_evidence()
        denied = self._denied_evidence()

        self.assertNotEqual(allowed.decision, denied.decision)
        self.assertNotEqual(allowed.invocation_digest, denied.invocation_digest)
        self.assertNotEqual(allowed.decision_digest, denied.decision_digest)
        self.assertNotEqual(allowed.evidence_digest, denied.evidence_digest)
        self.assertFalse(denied.tool_invoked)
        self.assertTrue(allowed.tool_invoked)


if __name__ == "__main__":
    unittest.main()