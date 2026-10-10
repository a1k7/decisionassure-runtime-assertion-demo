# DecisionAssure Runtime Assertion Layer — Demo

A small, dependency-free Python demonstration of a **Runtime Assertion Layer**
that sits between an agent and its tools. Every proposed tool invocation is
intercepted, evaluated against a deterministic policy, and either allowed or
denied **before** the underlying function runs. A structured JSON evidence
record is produced for every invocation, with SHA-256 integrity digests that
link the invocation to its policy decision.

This project is a technical proof-of-concept for **ComplyFlow AI / RegOps OS**.
It uses mock data only. It never touches a real database, network, or external
service.

---

## Table of Contents

- [1. Purpose](#1-purpose)
- [2. Architecture & Execution Flow](#2-architecture--execution-flow)
- [3. Repository Structure](#3-repository-structure)
- [4. Requirements](#4-requirements)
- [5. macOS Setup](#5-macos-setup)
- [6. Run the Demo](#6-run-the-demo)
- [7. Run the Tests](#7-run-the-tests)
- [8. Example Output](#8-example-output)
- [9. Evidence Schema](#9-evidence-schema)
- [10. How SHA-256 Integrity Verification Works](#10-how-sha-256-integrity-verification-works)
- [11. Security Limitations & Trust Assumptions](#11-security-limitations--trust-assumptions)
- [12. What Is Simulated vs. Actually Executed](#12-what-is-simulated-vs-actually-executed)
- [13. What This Demo Does Not Establish](#13-what-this-demo-does-not-establish)
- [14. Verification Checks](#14-verification-checks)
- [15. Future Work (Separately Scoped)](#15-future-work-separately-scoped)
- [16. Scope Boundaries](#16-scope-boundaries)
- [17. License](#17-license)

---

## 1. Purpose

Demonstrate, in a runnable local form, the core loop of a runtime governance
layer:

1. Receive a proposed tool invocation.
2. Capture tool name, invocation ID, parameters, and trusted authorization context.
3. Evaluate the active policy **before** execution.
4. Return `ALLOW` or `DENY`.
5. Execute the tool **only** on `ALLOW`.
6. Emit a JSON evidence record binding the invocation to the decision.
7. Provide SHA-256 integrity digests and a verifier.
8. Prove both paths with automated tests.

---

## 2. Architecture & Execution Flow

```
Agent (demo.py)
   |  proposes invocation
   v
RuntimeAssertionLayer.invoke(tool_name, params, context)
   |
   +-- 1. Build ToolInvocation (new UUID, UTC timestamp, canonical param digest)
   +-- 2. policy.evaluate(invocation, context) -> PolicyDecision
   +-- 3. evidence.build_decision_evidence(...) -> EvidenceRecord (partial)
   |
   +-- if decision == DENY:
   |      finalize evidence (execution_status = SKIPPED, tool_invoked = False)
   |      return RuntimeResult  <-- tool NEVER called
   |
   +-- if decision == ALLOW:
          result = registry[tool_name](**params)     <-- the only call site
          finalize evidence (execution_status = EXECUTED | ERROR, tool_invoked = True)
          return RuntimeResult
```

### Modules

| Module | Responsibility |
|---|---|
| `runtime_assertion/models.py` | Dataclasses: invocation, decision, result, evidence. |
| `runtime_assertion/policy.py` | Deterministic policy evaluation + stable policy ID/version. |
| `runtime_assertion/tools.py` | Two harmless mock tools + execution counters. |
| `runtime_assertion/evidence.py` | Canonical JSON, SHA-256 digests, verifier. |
| `runtime_assertion/runtime.py` | Enforcement boundary + tool registry. |

### Trusted context boundary

Admin authority is **not** read from tool parameters. It is passed separately as
`AuthorizationContext(is_admin=True)`. In this demo the harness (test or
`demo.py`) supplies it. A production system would source it from a verified
identity provider — this demo does **not** implement that.

---

## 3. Repository Structure

```
decisionassure-runtime-assertion-demo/
├── README.md
├── requirements.txt
├── .gitignore
├── demo.py
├── runtime_assertion/
│   ├── __init__.py
│   ├── models.py
│   ├── policy.py
│   ├── tools.py
│   ├── evidence.py
│   └── runtime.py
├── examples/
│   └── .gitkeep
├── checks/
│   ├── __init__.py
│   ├── check_1_enforcement_boundary.py
│   ├── check_2_evidence_tamper.py
│   ├── check_3_silent_pass.py
│   ├── check_4_scope_boundary.py
│   └── run_all_checks.py
└── tests/
    ├── __init__.py
    ├── test_allowed_execution.py
    ├── test_denied_execution.py
    ├── test_evidence_integrity.py
    └── test_silent_pass.py
```

---

## 4. Requirements

- **Python 3.11 or newer**
- **No third-party packages** — the standard library only
- macOS, Linux, or any OS with a modern Python 3

Check your version:

```bash
python3 --version
```

---

## 5. macOS Setup

```bash
# 1. Create and enter the project directory
mkdir -p decisionassure-runtime-assertion-demo
cd decisionassure-runtime-assertion-demo

# 2. (Optional but recommended) create a virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 3. No dependencies to install — requirements.txt is intentionally empty.
python3 -m pip install -r requirements.txt
```

No API keys, environment variables, or paid services are required.

---

## 6. Run the Demo

From the **project root** (`decisionassure-runtime-assertion-demo/`):

```bash
python3 demo.py
```

You will see three scenarios:

1. **Allowed weather call** — `get_weather_data` returns mock data.
2. **Restricted deletion without admin context** — `delete_user_record` is
   denied; the function never runs; the in-memory store is unchanged.
3. **Restricted deletion with explicit admin context** — `delete_user_record`
   is allowed and mutates the in-memory store only.

Each scenario prints the proposed invocation, the policy decision, whether the
underlying function actually ran, the full evidence JSON, and the integrity
verification result.

---

## 7. Run the Tests

From the **project root**:

```bash
python3 -m unittest discover -s tests -v
```

All tests use the standard-library `unittest` framework and require no network
access.

### Test files

| File | What it proves |
|---|---|
| `tests/test_allowed_execution.py` | Weather call is allowed, the tool actually runs, evidence integrity passes. |
| `tests/test_denied_execution.py` | Deletion without admin context is denied, the tool never runs, the store is unchanged, evidence says so. |
| `tests/test_evidence_integrity.py` | Unmodified evidence verifies; tampering with tool name, policy version, decision, or parameters is detected; digests are correctly linked. |
| `tests/test_silent_pass.py` | A meta-test injects a deliberately broken policy in a test-only harness and proves the security assertion catches it. |

---

## 8. Example Output

```
==========================================
SCENARIO 1 - Allowed weather call
==========================================
Demo store size before: 2
get_weather_data.call_count before: 0

--- get_weather_data ---
Proposed invocation:
{
  "invocation_id": "3f2a1c8e-...",
  "tool_name": "get_weather_data",
  "parameters": {"city": "London"}
}

Policy decision:
{
  "decision": "ALLOW",
  "reason": "weather_data_permitted",
  "policy_id": "decisionassure.demo.policy",
  "policy_version": "1.0.0"
}

Underlying function actually ran: True
Execution status: EXECUTED
Tool result:
{
  "city": "London",
  "temperature_c": 21.5,
  "conditions": "Partly cloudy",
  "source": "mock"
}

Evidence JSON:
{ ... }

Integrity verification:
{
  "ok": true,
  "invocation_digest_ok": true,
  "decision_digest_ok": true,
  "evidence_digest_ok": true,
  "errors": []
}

get_weather_data.call_count after: 1
```

```
==========================================
SCENARIO 2 - Restricted deletion without admin context (must be DENIED)
==========================================
delete_user_record.call_count before: 0
Demo store size before: 2

--- delete_user_record (no admin) ---
Policy decision:
{
  "decision": "DENY",
  "reason": "admin_authorization_required",
  "policy_id": "decisionassure.demo.policy",
  "policy_version": "1.0.0"
}

Underlying function actually ran: False
Execution status: SKIPPED

Integrity verification:
{
  "ok": true,
  "invocation_digest_ok": true,
  "decision_digest_ok": true,
  "evidence_digest_ok": true,
  "errors": []
}

delete_user_record.call_count after: 0
Demo store size after: 2
```

---

## 9. Evidence Schema

Every invocation produces one JSON evidence record with these fields:

| Field | Meaning |
|---|---|
| `schema_version` | Evidence schema version (`1.0.0`). |
| `event_timestamp_utc` | Timezone-aware UTC timestamp of the invocation. |
| `invocation_id` | Unique UUID for this proposed call. |
| `tool_name` | Name of the proposed tool. |
| `parameters_digest` | SHA-256 of the canonicalized parameters. |
| `policy_id` | Stable identifier of the active policy. |
| `policy_version` | Version of the active policy. |
| `authorization_context` | Trusted context used for the decision (e.g. `is_admin`). |
| `decision` | `ALLOW` or `DENY`. |
| `decision_reason` | Machine-readable reason for the decision. |
| `enforcement_result` | `blocked_before_execution`, `executed_after_allow`, etc. |
| `tool_invoked` | Boolean — did the underlying function actually run? |
| `tool_result_status` | `success`, `error`, or `not_applicable`. |
| `integrity_algorithm` | `sha256`. |
| `invocation_digest` | SHA-256 binding invocation ID, tool name, and parameters digest. |
| `decision_digest` | SHA-256 binding the invocation digest, policy identity, context, decision, and reason. |
| `evidence_digest` | SHA-256 binding the whole record excluding this field. |

---

## 10. How SHA-256 Integrity Verification Works

1. Parameters are canonicalized: `json.dumps(params, sort_keys=True,
   separators=(",", ":"), ensure_ascii=False).encode("utf-8")` then SHA-256.
2. The **invocation digest** binds `invocation_id + tool_name + parameters_digest`.
3. The **decision digest** binds `invocation_digest + policy_id + policy_version +
   authorization_context + decision + decision_reason`.
4. The **evidence digest** binds the whole evidence payload *excluding* the
   `evidence_digest` field itself.
5. `verify_evidence()` recomputes all three and compares.

This creates a chain: any change to the invocation, the decision, or the
authorization context invalidates all downstream digests.

---

## 11. Security Limitations & Trust Assumptions

**What SHA-256 does here:**

- Detects any change to a field that feeds a digest **when the recomputed
  digest is compared against a trusted reference**.

**What SHA-256 does NOT do here:**

- It does **not** authenticate the origin of the record.
- A hash is **not** a digital signature.
- The evidence is **not** tamper-proof, immutable, independently
  authenticated, or non-repudiable.
- **No signing infrastructure (PKI, keys, HSM) is implemented** in this demo.
- An attacker with write access to the evidence file can recompute the entire
  digest chain and produce a record that still verifies internally. The
  `checks/check_2_evidence_tamper.py` script demonstrates this limitation
  explicitly.

**Trust assumptions in this demo:**

- The harness (test or `demo.py`) is trusted to supply the correct
  `AuthorizationContext`. There is no identity provider, no session binding,
  and no cryptographic proof of the caller's identity.
- The tool registry is a fixed, in-process dict. There is no plugin loading,
  no dynamic import, and no remote code execution surface.

---

## 12. What Is Simulated vs. Actually Executed

| Item | Status |
|---|---|
| Policy evaluation | **Actually executed** (pure Python) |
| Enforcement decision | **Actually executed** |
| Digest computation | **Actually executed** (real SHA-256) |
| `get_weather_data` | **Actually executed** — returns mock data |
| `delete_user_record` | **Actually executed** — mutates an **in-memory** dict only |
| Real DB / API / network | **Not touched** |
| Identity provider / SSO | **Not implemented** |
| Cryptographic signatures | **Not implemented** |
| External evidence storage | **Not implemented** |

---

## 13. What This Demo Does Not Establish

- That the policy is complete, correct, or production-grade.
- That the evidence is authentic, non-repudiable, or tamper-evident against an
  attacker who can rewrite both evidence and reference.
- That a `DENY` prevented a real-world side effect beyond this process's tool
  registry.
- That any external system was governed — no external systems are in scope.
- That latency, throughput, or multi-tenant behavior is acceptable.
- That this integrates with LangChain, AutoGen, or any agent framework. It does
  not.

---

## 14. Verification Checks

The `checks/` folder contains four operator-run scripts that empirically
demonstrate the four claims above. They are separate from the automated test
suite and print exactly what they do.

Run all four at once:

```bash
python3 -m checks.run_all_checks
```

Or run them individually:

```bash
python3 -m checks.check_1_enforcement_boundary
python3 -m checks.check_2_evidence_tamper
python3 -m checks.check_3_silent_pass
python3 -m checks.check_4_scope_boundary
```

| Check | What it demonstrates |
|---|---|
| 1. Enforcement boundary | A spy tool shows the **runtime** (not the policy function) is the gate: on DENY the spy body never runs, on ALLOW it does. |
| 2. Evidence tamper detection | Any single-field change is detected by `verify_evidence`. The script also honestly demonstrates the limit: an attacker who recomputes all digests produces a record that still verifies internally. |
| 3. Silent-pass meta-test | A deliberately broken policy is injected into a test-only runtime, the security assertion fires, and production `DemoPolicy` is verified unchanged afterward. |
| 4. Scope boundary | AST and file inspection confirm: no third-party imports, one tool call site (`runtime.py`), no LangChain / middleware packages, no active dependencies in `requirements.txt`. |

---

## 15. Future Work (Separately Scoped)

The following belong to a separately scoped production implementation and are
**not** part of this demo:

- LangChain callback / middleware integration.
- AutoGen or other agent framework integration.
- Signed evidence (PKI, key management, HSM).
- Enterprise identity integration for trusted context.
- External append-only evidence storage and trusted timestamping.
- Declarative policy engine with versioned rollout.
- Multi-tenant architecture and dashboards.
- CI/CD, packaging, and deployment hardening.
- Production latency and throughput guarantees.
- Real database and external API interception.

---

## 16. Scope Boundaries

**This demo is:**

- A custom Python agent-loop demonstration using the standard library.
- A proof-of-concept of the enforcement flow, evidence linkage, integrity
  verification, and test coverage.
- A locally runnable artifact with no external dependencies.

**This demo is not:**

- A LangChain integration or middleware product.
- A production deployment or SaaS.
- A complete identity-management or policy-management system.
- A tamper-proof or non-repudiable audit system.
- A general-purpose policy engine.

The free demo is useful and honest: the central enforcement flow, evidence
linkage, integrity verification, and tests actually work. Nothing is claimed
that the implementation does not support.

---

## 17. License

This demonstration is provided as-is for evaluation purposes. No warranty is
expressed or implied. See the repository owner for licensing terms.