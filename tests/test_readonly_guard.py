"""Automated read-only enforcement — the open-core security guarantee.

Any pull request that introduces a write/mutate cloud SDK call or a write
OAuth scope in provider code FAILS CI here, before it can ever merge.
Two independent layers: AST call-graph scanning + regex scope scanning.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

PROVIDERS_DIR = Path(__file__).parent.parent / "src" / "uk_caf_collector" / "providers"

# Method-name prefixes that mutate cloud state. Matching is on the method
# name segment, so `client.delete_bucket(...)` and `iam.create_user(...)`
# are both caught.
WRITE_PREFIXES = (
    "create_", "put_", "delete_", "update_", "patch",
    "set_", "modify_", "attach_", "detach_", "remove_",
)

# Exact dangerous call shapes / scopes — regex over source text.
WRITE_SCOPE_RE = re.compile(r"ReadWrite|Write\.All|\.post\(", re.IGNORECASE)


def _attr_name(node: ast.AST) -> str:
    """Dotted name of an attribute chain, e.g. client.iam.create_user -> 'create_user'."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _violations_in_file(path: Path) -> list[str]:
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))
    problems: list[str] = []

    # Waivers are permitted ONLY inside mock.py — sample telemetry there
    # legitimately *describes* dangerous grants as evidence data. Any
    # `readonly-guard:allow` anywhere in azure.py / aws.py / gcp.py is an
    # attempt to bypass the guard on real cloud code and is itself a violation.
    if path.name != "mock.py" and "readonly-guard:allow" in source:
        for i, line_text in enumerate(source.splitlines(), start=1):
            if "readonly-guard:allow" in line_text:
                problems.append(
                    f"{path.name}:{i} waiver `readonly-guard:allow` is forbidden "
                    f"outside providers/mock.py — real provider code must be genuinely read-only"
                )

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _attr_name(node.func)
            leaf = name.split(".")[-1] if name else ""
            for prefix in WRITE_PREFIXES:
                if leaf.startswith(prefix):
                    problems.append(f"{path.name}:{node.lineno} write-like call `{name}`")
                    break

    lines = source.splitlines()
    for match in WRITE_SCOPE_RE.finditer(source):
        line = source[: match.start()].count("\n") + 1
        if "readonly-guard:allow" in lines[line - 1]:
            continue  # only reachable in mock.py — forbidden elsewhere per above
        # allow the push endpoint comment/docs mentioning X-API-Key etc; only
        # flag when it is an actual SDK-ish invocation or OAuth write scope
        snippet = source[max(0, match.start() - 60):match.end() + 40].replace("\n", " ")
        if ".post(" in match.group() and "httpx" not in snippet and "respx" not in snippet:
            problems.append(f"{path.name}:{line} suspicious POST call: …{snippet.strip()[:80]}…")
        elif ".post(" not in match.group():
            problems.append(f"{path.name}:{line} write OAuth scope in provider: …{snippet.strip()[:80]}…")
    return problems


def test_providers_contain_no_write_calls():
    assert PROVIDERS_DIR.is_dir(), f"providers dir missing: {PROVIDERS_DIR}"
    all_problems: list[str] = []
    scanned = 0
    for path in sorted(PROVIDERS_DIR.glob("*.py")):
        if path.name == "__init__.py":
            continue
        scanned += 1
        all_problems.extend(_violations_in_file(path))
    assert scanned >= 4, "expected azure/aws/gcp/mock providers to scan"
    assert not all_problems, "READ-ONLY VIOLATIONS:\n" + "\n".join(all_problems)


def test_no_write_iam_policy_language_in_docs():
    """The README must never recommend the over-broad ReadOnlyAccess AWS policy."""
    readme = Path(__file__).parent.parent / "README.md"
    if readme.exists():
        text = readme.read_text(encoding="utf-8")
        for bad in re.finditer(r"ReadOnlyAccess", text):
            line = text[: bad.start()].count("\n") + 1
            snippet = text[max(0, bad.start() - 120):bad.end() + 60].lower()
            assert "never" in snippet or "not" in snippet, (
                f"README.md:{line} mentions ReadOnlyAccess without prohibition"
            )
