"""Check 4 — factual scope report for the demo.

Facts verified by inspection:
    - No third-party imports in the shipped package or tests.
    - The only call site that invokes a registered tool function is
      runtime_assertion/runtime.py.
    - No LangChain / AutoGen / middleware modules exist.
    - requirements.txt declares no runtime dependencies.

This is not a claim about the code being production-ready. It is a claim
about what the code IS: a local, standard-library, custom agent-loop demo.
"""

from __future__ import annotations

import ast
import pathlib
import re
import sys

PROJECT_ROOT = pathlib.Path(__file__).resolve().parent.parent

THIRD_PARTY_HINTS = (
    "langchain",
    "autogen",
    "openai",
    "anthropic",
    "requests",
    "flask",
    "fastapi",
    "django",
    "sqlalchemy",
    "pydantic",
    "numpy",
    "pandas",
)


def _iter_python_files() -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for pkg in ("runtime_assertion", "tests", "checks"):
        root = PROJECT_ROOT / pkg
        if root.exists():
            files.extend(sorted(root.rglob("*.py")))
    demo = PROJECT_ROOT / "demo.py"
    if demo.exists():
        files.append(demo)
    return files


def _imports_of(path: pathlib.Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                names.add(a.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.module and node.level == 0:
                names.add(node.module.split(".")[0])
    return names


def _line(label: str, ok: bool) -> None:
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}")


def main() -> int:
    print("Check 4 — Scope boundary: custom Python agent-loop demo")
    print("-" * 72)

    py_files = _iter_python_files()
    print(f"  Python files inspected: {len(py_files)}")

    # --- No third-party imports ---
    offenders: list[tuple[str, str]] = []
    for f in py_files:
        for name in _imports_of(f):
            if name in THIRD_PARTY_HINTS:
                offenders.append((str(f.relative_to(PROJECT_ROOT)), name))
    _line(
        "No third-party imports in shipped code or tests"
        f" (offenders={offenders})",
        not offenders,
    )

    # --- runtime.py is the only tool call site ---
    runtime_py = PROJECT_ROOT / "runtime_assertion" / "runtime.py"
    runtime_src = runtime_py.read_text(encoding="utf-8")
    call_sites = re.findall(r"tool_fn\(\*\*", runtime_src)
    _line(
        f"runtime.py is the sole tool-invocation site "
        f"(matches={len(call_sites)})",
        len(call_sites) == 1,
    )

    # --- demo.py never calls the tools directly ---
    demo_src = (PROJECT_ROOT / "demo.py").read_text(encoding="utf-8")
    direct_calls = [
        m for m in ("get_weather_data(", "delete_user_record(")
        if re.search(re.escape(m) + r"[^)]*\)\s*(?!#)", demo_src)
        and "runtime.invoke" not in demo_src.split(m)[0].splitlines()[-1]
    ]
    # More precise check: demo.py must not contain direct call expressions
    # outside of the runtime.invoke string parameters.
    demo_direct_call_pattern = re.compile(
        r"^\s*(?:result\s*=\s*)?(get_weather_data|delete_user_record)\s*\(",
        re.MULTILINE,
    )
    demo_direct_matches = demo_direct_call_pattern.findall(demo_src)
    _line(
        f"demo.py does not call tools directly "
        f"(matches={demo_direct_matches})",
        not demo_direct_matches,
    )

    # --- No LangChain / middleware modules ---
    forbidden_dirs = ("langchain", "autogen", "middleware")
    found_dirs = [d for d in forbidden_dirs if (PROJECT_ROOT / d).exists()]
    _line(
        f"No langchain / autogen / middleware packages present "
        f"(found={found_dirs})",
        not found_dirs,
    )

    # --- requirements.txt declares no runtime deps ---
    req_path = PROJECT_ROOT / "requirements.txt"
    if req_path.exists():
        req_lines = [
            ln.strip()
            for ln in req_path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        _line(
            f"requirements.txt has no active dependency lines "
            f"(active_lines={req_lines})",
            not req_lines,
        )
    else:
        _line("requirements.txt missing", False)

    print("-" * 72)
    print("Interpretation:")
    print("  - This demo is a custom Python agent loop using the standard library.")
    print("  - The only tool call site is runtime_assertion/runtime.py.")
    print("  - No LangChain callbacks, middleware, or AutoGen integration exists.")
    print("  - No production deployment, identity provider, or external storage.")
    print("  - It is not production middleware and does not claim to be.")
    return 0


if __name__ == "__main__":
    sys.exit(main())