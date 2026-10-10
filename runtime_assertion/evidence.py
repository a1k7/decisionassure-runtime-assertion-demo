"""Evidence construction and SHA-256 integrity verification."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Mapping

from .models import (
    AuthorizationContext,
    EvidenceRecord,
    ExecutionStatus,
    PolicyDecision,
    ToolInvocation,
)

SCHEMA_VERSION = "1.0.0"
INTEGRITY_ALGORITHM = "sha256"


class UnsupportedEvidenceValue(TypeError):
    """Raised when a value cannot be canonically serialized."""


def _reject_unsupported(value: Any) -> Any:
    raise UnsupportedEvidenceValue(
        f"unsupported value type for canonical JSON: {type(value).__name__}"
    )


def _canonical_json(obj: Any) -> bytes:
    try:
        return json.dumps(
            obj,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
            default=_reject_unsupported,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise UnsupportedEvidenceValue(str(exc)) from exc


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parameters_digest(parameters: Mapping[str, Any]) -> str:
    return sha256_hex(_canonical_json(dict(parameters)))


def compute_invocation_digest(
    invocation_id: str,
    tool_name: str,
    params_digest: str,
) -> str:
    payload = {
        "invocation_id": invocation_id,
        "tool_name": tool_name,
        "parameters_digest": params_digest,
    }
    return sha256_hex(_canonical_json(payload))


def compute_decision_digest(
    invocation_digest: str,
    policy_id: str,
    policy_version: str,
    authorization_context: Mapping[str, Any],
    decision: str,
    decision_reason: str,
) -> str:
    payload = {
        "invocation_digest": invocation_digest,
        "policy_id": policy_id,
        "policy_version": policy_version,
        "authorization_context": dict(authorization_context),
        "decision": decision,
        "decision_reason": decision_reason,
    }
    return sha256_hex(_canonical_json(payload))


def compute_evidence_digest(evidence_without_final: Mapping[str, Any]) -> str:
    return sha256_hex(_canonical_json(dict(evidence_without_final)))


def build_decision_evidence(
    invocation: ToolInvocation,
    decision: PolicyDecision,
    context: AuthorizationContext,
) -> EvidenceRecord:
    """Build the pre-execution portion of the evidence record."""
    params_digest = parameters_digest(invocation.parameters)
    invocation_digest = compute_invocation_digest(
        invocation_id=invocation.invocation_id,
        tool_name=invocation.tool_name,
        params_digest=params_digest,
    )
    auth_ctx = dict(context.to_canonical())
    decision_digest = compute_decision_digest(
        invocation_digest=invocation_digest,
        policy_id=decision.policy_id,
        policy_version=decision.policy_version,
        authorization_context=auth_ctx,
        decision=decision.decision.value,
        decision_reason=decision.reason,
    )

    enforcement_result = (
        "blocked_before_execution"
        if decision.decision.value == "DENY"
        else "authorized_for_execution"
    )

    return EvidenceRecord(
        schema_version=SCHEMA_VERSION,
        event_timestamp_utc=invocation.timestamp_utc.isoformat(),
        invocation_id=invocation.invocation_id,
        tool_name=invocation.tool_name,
        parameters_digest=params_digest,
        policy_id=decision.policy_id,
        policy_version=decision.policy_version,
        authorization_context=auth_ctx,
        decision=decision.decision.value,
        decision_reason=decision.reason,
        enforcement_result=enforcement_result,
        tool_invoked=False,
        tool_result_status="not_applicable",
        integrity_algorithm=INTEGRITY_ALGORITHM,
        invocation_digest=invocation_digest,
        decision_digest=decision_digest,
        evidence_digest="",
    )


def finalize_evidence(
    partial: EvidenceRecord,
    *,
    tool_invoked: bool,
    execution_status: ExecutionStatus,
    enforcement_result: str,
    tool_result_status: str,
) -> EvidenceRecord:
    """Attach execution outcome and compute the final evidence digest."""
    payload = partial.to_dict()
    payload.pop("evidence_digest", None)
    payload["tool_invoked"] = tool_invoked
    payload["tool_result_status"] = tool_result_status
    payload["enforcement_result"] = enforcement_result
    # execution_status is intentionally carried by the RuntimeResult, not the
    # evidence payload. Keep the parameter for caller clarity.
    _ = execution_status

    final_digest = compute_evidence_digest(payload)
    payload["evidence_digest"] = final_digest

    return EvidenceRecord(
        schema_version=payload["schema_version"],
        event_timestamp_utc=payload["event_timestamp_utc"],
        invocation_id=payload["invocation_id"],
        tool_name=payload["tool_name"],
        parameters_digest=payload["parameters_digest"],
        policy_id=payload["policy_id"],
        policy_version=payload["policy_version"],
        authorization_context=payload["authorization_context"],
        decision=payload["decision"],
        decision_reason=payload["decision_reason"],
        enforcement_result=payload["enforcement_result"],
        tool_invoked=payload["tool_invoked"],
        tool_result_status=payload["tool_result_status"],
        integrity_algorithm=payload["integrity_algorithm"],
        invocation_digest=payload["invocation_digest"],
        decision_digest=payload["decision_digest"],
        evidence_digest=payload["evidence_digest"],
    )


def verify_evidence(evidence: EvidenceRecord) -> dict:
    """Recompute digests and report internal consistency."""
    errors: list[str] = []

    expected_invocation_digest = compute_invocation_digest(
        invocation_id=evidence.invocation_id,
        tool_name=evidence.tool_name,
        params_digest=evidence.parameters_digest,
    )
    invocation_ok = expected_invocation_digest == evidence.invocation_digest
    if not invocation_ok:
        errors.append("invocation_digest mismatch")

    expected_decision_digest = compute_decision_digest(
        invocation_digest=evidence.invocation_digest,
        policy_id=evidence.policy_id,
        policy_version=evidence.policy_version,
        authorization_context=evidence.authorization_context,
        decision=evidence.decision,
        decision_reason=evidence.decision_reason,
    )
    decision_ok = expected_decision_digest == evidence.decision_digest
    if not decision_ok:
        errors.append("decision_digest mismatch")

    payload = evidence.to_dict()
    payload.pop("evidence_digest", None)
    expected_evidence_digest = compute_evidence_digest(payload)
    evidence_ok = expected_evidence_digest == evidence.evidence_digest
    if not evidence_ok:
        errors.append("evidence_digest mismatch")

    return {
        "ok": invocation_ok and decision_ok and evidence_ok,
        "invocation_digest_ok": invocation_ok,
        "decision_digest_ok": decision_ok,
        "evidence_digest_ok": evidence_ok,
        "errors": errors,
    }