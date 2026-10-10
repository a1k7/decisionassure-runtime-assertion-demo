"""Check 2 — evidence tampering detection, and its honest limits.

Part A (detection): mutate individual fields and confirm verify_evidence fails.
Part B (limit):     recompute ALL digests after tampering. The forged record
                    will still "verify" internally, because SHA-256 detects
                    change only against a trusted reference — and the file
                    itself carries no external reference.

This is not a bug. It is the boundary the README describes. The demonstration
is meant to show that we are honest about what a plain digest does NOT do.
"""

from __future__ import annotations

import sys
from dataclasses import replace

from runtime_assertion.evidence import (
    compute_decision_digest,
    compute_evidence_digest,
    compute_invocation_digest,
    verify_evidence,
)
from runtime_assertion.models import AuthorizationContext, Decision, EvidenceRecord
from runtime_assertion.runtime import RuntimeAssertionLayer
from runtime_assertion.tools import reset_demo_state


def _line(label: str, ok: bool) -> None:
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}")


def _recompute_all_digests(ev: EvidenceRecord) -> EvidenceRecord:
    """Recompute the whole digest chain as an attacker with write access would."""
    invocation_digest = compute_invocation_digest(
        invocation_id=ev.invocation_id,
        tool_name=ev.tool_name,
        params_digest=ev.parameters_digest,
    )
    decision_digest = compute_decision_digest(
        invocation_digest=invocation_digest,
        policy_id=ev.policy_id,
        policy_version=ev.policy_version,
        authorization_context=ev.authorization_context,
        decision=ev.decision,
        decision_reason=ev.decision_reason,
    )
    payload = ev.to_dict()
    payload.pop("evidence_digest", None)
    payload["invocation_digest"] = invocation_digest
    payload["decision_digest"] = decision_digest
    evidence_digest = compute_evidence_digest(payload)

    return replace(
        ev,
        invocation_digest=invocation_digest,
        decision_digest=decision_digest,
        evidence_digest=evidence_digest,
    )


def main() -> int:
    print("Check 2 — Evidence tampering detection, and its limits")
    print("-" * 72)

    reset_demo_state()
    runtime = RuntimeAssertionLayer()
    original = runtime.invoke("get_weather_data", {"city": "Rome"}).evidence

    # Sanity: original verifies.
    _line("Original evidence verifies", verify_evidence(original)["ok"])

    # --- Part A: single-field tampering is caught ---
    cases = {
        "tool_name": replace(original, tool_name="evil_tool"),
        "policy_version": replace(original, policy_version="9.9.9"),
        "decision": replace(original, decision=Decision.DENY.value),
        "parameters_digest": replace(original, parameters_digest="0" * 64),
        "decision_reason": replace(original, decision_reason="fabricated_reason"),
        "authorization_context": replace(
            original, authorization_context={"is_admin": True, "subject": "attacker"}
        ),
    }
    part_a_ok = True
    for label, tampered in cases.items():
        result = verify_evidence(tampered)
        detected = not result["ok"]
        part_a_ok = part_a_ok and detected
        _line(
            f"Tampering with '{label}' detected "
            f"(errors={result['errors']})",
            detected,
        )

    # --- Part B: full re-hash is NOT detected internally (honest limitation) ---
    forged = replace(original, tool_name="evil_tool")
    forged = _recompute_all_digests(forged)
    forged_verifies = verify_evidence(forged)["ok"]
    _line(
        "Attacker who recomputes ALL digests yields a record that still "
        "verifies internally (expected)",
        forged_verifies,
    )

    print("-" * 72)
    print(f"Check 2 result: {'PASS' if part_a_ok else 'FAIL'} for detection; "
          f"forgery limitation acknowledged: {forged_verifies}")
    print(
        "Interpretation: SHA-256 detects change only when compared against a\n"
        "trusted reference. The demo does not implement signing, PKI, or\n"
        "external anchoring, so a determined attacker with write access to the\n"
        "evidence file can recompute the chain. That is exactly what the\n"
        "README states under 'Important limitations'."
    )
    return 0 if part_a_ok else 1


if __name__ == "__main__":
    sys.exit(main())