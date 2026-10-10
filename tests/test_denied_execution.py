"""Denied path: policy blocks, tool must NOT run, store unchanged, evidence says so."""

from __future__ import annotations

import unittest

from runtime_assertion import (
    AuthorizationContext,
    Decision,
    ExecutionStatus,
    RuntimeAssertionLayer,
)
from runtime_assertion.evidence import verify_evidence
from runtime_assertion.tools import delete_user_record, reset_demo_state, snapshot_demo_store


class TestDeniedExecution(unittest.TestCase):
    def setUp(self) -> None:
        reset_demo_state()
        self.runtime = RuntimeAssertionLayer()

    def test_delete_without_admin_is_denied(self) -> None:
        result = self.runtime.invoke(
            "delete_user_record",
            {"user_id": "user-001"},
            context=AuthorizationContext(is_admin=False),
        )
        self.assertEqual(result.decision.decision, Decision.DENY)
        self.assertEqual(result.decision.reason, "admin_authorization_required")
        self.assertEqual(result.execution_status, ExecutionStatus.SKIPPED)
        self.assertFalse(result.was_executed)

    def test_denied_deletion_never_invokes_tool(self) -> None:
        before = delete_user_record.call_count  # type: ignore[attr-defined]
        self.runtime.invoke(
            "delete_user_record",
            {"user_id": "user-001"},
            context=AuthorizationContext(is_admin=False),
        )
        after = delete_user_record.call_count  # type: ignore[attr-defined]
        self.assertEqual(after, before, "restricted function must NOT run on DENY")

    def test_denied_deletion_leaves_store_unchanged(self) -> None:
        before = snapshot_demo_store()
        self.runtime.invoke(
            "delete_user_record",
            {"user_id": "user-001"},
            context=AuthorizationContext(is_admin=False),
        )
        after = snapshot_demo_store()
        self.assertEqual(before, after)

    def test_denied_evidence_says_tool_was_not_invoked(self) -> None:
        result = self.runtime.invoke(
            "delete_user_record",
            {"user_id": "user-001"},
            context=AuthorizationContext(is_admin=False),
        )
        ev = result.evidence
        self.assertFalse(ev.tool_invoked)
        self.assertEqual(ev.tool_result_status, "not_applicable")
        self.assertEqual(ev.decision, Decision.DENY.value)
        self.assertEqual(ev.enforcement_result, "blocked_before_execution")

        verification = verify_evidence(ev)
        self.assertTrue(verification["ok"], msg=verification["errors"])

    def test_unknown_tool_is_denied_and_never_runs(self) -> None:
        result = self.runtime.invoke("does_not_exist", {"x": 1})
        self.assertEqual(result.decision.decision, Decision.DENY)
        self.assertEqual(result.decision.reason, "unknown_tool")
        self.assertFalse(result.evidence.tool_invoked)

    def test_missing_required_parameter_is_denied(self) -> None:
        result = self.runtime.invoke("delete_user_record", {})
        self.assertEqual(result.decision.decision, Decision.DENY)
        self.assertTrue(result.decision.reason.startswith("missing_required_parameters"))
        self.assertFalse(result.evidence.tool_invoked)


if __name__ == "__main__":
    unittest.main()