"""Static checks: the agents package cannot reach decision, approval, audit-write or policy-write paths."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
from pydantic import BaseModel

import agentshield.agents as pkg
from agentshield.agents import contracts

AGENTS_DIR = Path(pkg.__file__).parent
FILES = sorted(AGENTS_DIR.rglob("*.py"))

# The only agentshield modules outside the agents package that analyst code may import.
ALLOWED_EXTERNAL = {
    "agentshield.policy.engine": {"evals.py"},  # load_bundle (pure parse)
    "agentshield.gateway.offline": {"evals.py"},  # decide_offline (pure, no DB, no audit)
    "agentshield.db.models": {"service.py"},  # read-only SELECTs on AuditEvent / Tool
}
FORBIDDEN_CALLS = {"__import__", "import_module", "exec", "eval"}


def _imports(tree: ast.AST):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                yield a.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            yield node.module


@pytest.mark.parametrize("path", FILES, ids=lambda p: str(p.relative_to(AGENTS_DIR)))
def test_no_imports_of_write_paths(path):
    tree = ast.parse(path.read_text())
    for mod in _imports(tree):
        if not mod.startswith("agentshield") or mod.startswith("agentshield.agents"):
            continue
        assert mod in ALLOWED_EXTERNAL, f"{path.name} imports {mod}"
        assert path.name in ALLOWED_EXTERNAL[mod], f"{path.name} may not import {mod}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
            assert name not in FORBIDDEN_CALLS, f"{path.name} uses dynamic {name}()"


def test_no_write_statements_against_the_db():
    src = (AGENTS_DIR / "service.py").read_text()
    for word in ("insert(", "update(", "delete(", ".add(", ".commit(", ".flush(", "session.merge"):
        assert word not in src, word


def test_service_reads_audit_with_tenant_filter():
    src = (AGENTS_DIR / "service.py").read_text()
    assert "select(model).where(model.tenant_id == _tenant_key(tenant_id))" in src


def test_no_contract_field_can_carry_a_decision_or_verdict():
    bad = {
        "decision",
        "approve",
        "approved",
        "approval_decision",
        "effect",
        "verdict",
        "activate",
        "allow",
        "deny",
    }
    for name in dir(contracts):
        obj = getattr(contracts, name)
        if isinstance(obj, type) and issubclass(obj, BaseModel) and obj.__module__ == contracts.__name__:
            assert obj.model_config.get("extra") == "forbid", name
            assert not (bad & set(obj.model_fields)), f"{name} has {bad & set(obj.model_fields)}"
