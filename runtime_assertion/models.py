"""Data structures for the Runtime Assertion Layer demo."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Mapping, Optional


class Decision(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"


class ExecutionStatus(str, Enum):
    SKIPPED = "SKIPPED"
    EXECUTED = "EXECUTED"
    ERROR = "ERROR"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _new_invocation_id() -> str:
    return str(uuid.uuid4())


@dataclass(frozen=True)
class AuthorizationContext:
    """Trusted authorization context, supplied separately from tool params."""

    is_admin: bool = False
    subject: Optional[str] = None

    def to_canonical(self) -> Mapping[str, Any]:
        return {"is_admin": bool(self.is_admin), "subject": self.subject}


@dataclass(frozen=True)
class ToolInvocation:
    """A proposed tool call, before policy evaluation."""

    tool_name: str
    parameters: Mapping[str, Any]
    invocation_id: str = field(default_factory=_new_invocation_id)
    timestamp_utc: datetime = field(default_factory=_utc_now)

    def __post_init__(self) -> None:
        if not isinstance(self.tool_name, str) or not self.tool_name:
            raise ValueError("tool_name must be a non-empty string")
        if not isinstance(self.parameters, Mapping):
            raise ValueError("parameters must be a mapping")
        if not isinstance(self.invocation_id, str) or not self.invocation_id:
            raise ValueError("invocation_id must be a non-empty string")
        if self.timestamp_utc.tzinfo is None:
            raise ValueError("timestamp_utc must be timezone-aware")


@dataclass(frozen=True)
class PolicyDecision:
    decision: Decision
    reason: str
    policy_id: str
    policy_version: str


@dataclass(frozen=True)
class EvidenceRecord:
    """Structured, JSON-serializable evidence for one invocation."""

    schema_version: str
    event_timestamp_utc: str
    invocation_id: str
    tool_name: str
    parameters_digest: str
    policy_id: str
    policy_version: str
    authorization_context: Mapping[str, Any]
    decision: str
    decision_reason: str
    enforcement_result: str
    tool_invoked: bool
    tool_result_status: str
    integrity_algorithm: str
    invocation_digest: str
    decision_digest: str
    evidence_digest: str

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "event_timestamp_utc": self.event_timestamp_utc,
            "invocation_id": self.invocation_id,
            "tool_name": self.tool_name,
            "parameters_digest": self.parameters_digest,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "authorization_context": dict(self.authorization_context),
            "decision": self.decision,
            "decision_reason": self.decision_reason,
            "enforcement_result": self.enforcement_result,
            "tool_invoked": self.tool_invoked,
            "tool_result_status": self.tool_result_status,
            "integrity_algorithm": self.integrity_algorithm,
            "invocation_digest": self.invocation_digest,
            "decision_digest": self.decision_digest,
            "evidence_digest": self.evidence_digest,
        }


@dataclass(frozen=True)
class RuntimeResult:
    """What the enforcement layer returns to the caller."""

    invocation: ToolInvocation
    decision: PolicyDecision
    execution_status: ExecutionStatus
    tool_result: Any
    tool_error: Optional[str]
    evidence: EvidenceRecord

    @property
    def was_allowed(self) -> bool:
        return self.decision.decision == Decision.ALLOW

    @property
    def was_executed(self) -> bool:
        return self.execution_status in (ExecutionStatus.EXECUTED, ExecutionStatus.ERROR)