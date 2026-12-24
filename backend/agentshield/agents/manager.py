"""Agent Manager: deterministic router by job_type (no LLM planner).

Enforces the AgentTask contract: the job's required read-only tools must be in allowed_tools,
max_steps (step counter + LangGraph recursion_limit), timeout_s (whole job), token_budget
(passed to the narrate node). Writes an orchestration trace (JSONL) for every task, including
refused and failed ones. Disagreements or limit hits escalate to a human by failing closed;
the manager never relaxes a limit.
"""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.errors import GraphRecursionError

from agentshield.agents.analyzers.approval_brief import build_brief
from agentshield.agents.analyzers.inventory import analyze_inventory
from agentshield.agents.analyzers.policy_analyst import review_policy
from agentshield.agents.analyzers.threat_model import build_threat_model
from agentshield.agents.contracts import AgentTask
from agentshield.agents.graphs import (
    GraphDeps,
    StepLimitExceeded,
    build_investigation_graph,
    build_simple_graph,
)
from agentshield.agents.llm import NoneProvider
from agentshield.agents.toolbelt import ToolBelt, ToolNotAllowed

REQUIRED_TOOLS: dict[str, frozenset[str]] = {
    "investigation": frozenset({"audit.read", "registry.read"}),
    "tool_inventory": frozenset({"registry.read"}),
    "threat_model": frozenset({"registry.read"}),
    "policy_review": frozenset({"policy.read", "registry.read"}),
    "approval_brief": frozenset({"approval.read"}),
    "evaluation": frozenset({"eval.run"}),
}
OUTPUT_SCHEMAS = {
    "investigation": "InvestigationReport",
    "tool_inventory": "ToolInventoryReport",
    "threat_model": "ThreatModel",
    "policy_review": "PolicyReview",
    "approval_brief": "ApprovalBrief",
    "evaluation": "EvalRun",
}


class AgentLimitError(RuntimeError):
    """Raised when a task hits max_steps, recursion_limit or timeout_s. Fail closed; a human re-scopes."""


def state_dir() -> Path:
    """Where checkpoints and traces go (agent workflow state is not a security control).
    AGENTSHIELD_AGENT_STATE_DIR, else AGENTSHIELD_CHECKPOINT_DIR (compose: /tmp/agentshield), else
    <system temp>/agentshield. Never the working directory: the rootfs is read-only in compose and
    the repo must not collect state files."""
    env = os.environ.get("AGENTSHIELD_AGENT_STATE_DIR") or os.environ.get("AGENTSHIELD_CHECKPOINT_DIR")
    d = Path(env) if env else Path(tempfile.gettempdir()) / "agentshield"
    d.mkdir(parents=True, exist_ok=True)
    return d


@dataclass
class Manager:
    tools: dict[str, Callable[..., Awaitable[Any]]]
    provider: Any = field(default_factory=NoneProvider)
    checkpointer: Any = None
    trace_path: Path | None = None
    node_timeout_s: float | None = None

    def _trace(self, record: dict) -> None:
        path = self.trace_path or (state_dir() / "orchestration_trace.jsonl")
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, default=str) + "\n")

    async def run(self, task: AgentTask, payload: dict | None = None) -> dict:
        payload = payload or {}
        t0 = time.monotonic()
        rec: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(),
            "task_id": task.task_id,
            "tenant_id": task.tenant_id,
            "actor_id": task.actor_id,
            "job_type": task.job_type,
            "allowed_tools": sorted(task.allowed_tools),
            "max_steps": task.max_steps,
            "timeout_s": task.timeout_s,
            "token_budget": task.token_budget,
        }
        try:
            required = REQUIRED_TOOLS[task.job_type]
            missing = required - set(task.allowed_tools)
            if missing:
                raise ToolNotAllowed(
                    f"job {task.job_type} needs {sorted(missing)} which the task does not allow"
                )
            if task.output_schema != OUTPUT_SCHEMAS[task.job_type]:
                raise ValueError(f"output_schema must be {OUTPUT_SCHEMAS[task.job_type]}")
            belt = ToolBelt(
                allowed=frozenset(set(task.allowed_tools) & required),
                impls={k: v for k, v in self.tools.items() if k in required},
            )
            out, steps, node_trace = await asyncio.wait_for(
                self._dispatch(task, belt, payload), timeout=task.timeout_s
            )
            rec.update(status="completed", steps=steps, nodes=node_trace, tool_calls=belt.calls)
            return {
                "task_id": task.task_id,
                "job_type": task.job_type,
                "status": "completed",
                "output": out,
                "steps": steps,
                "tool_calls": belt.calls,
            }
        except (StepLimitExceeded, GraphRecursionError) as e:
            rec.update(status="limit_exceeded", error=str(e))
            raise AgentLimitError(str(e)) from e
        except TimeoutError as e:
            rec.update(status="timeout", error=f"timeout after {task.timeout_s}s")
            raise AgentLimitError(f"task timed out after {task.timeout_s}s") from e
        except Exception as e:
            rec.update(status="failed", error=f"{type(e).__name__}: {e}")
            raise
        finally:
            rec["elapsed_ms"] = round((time.monotonic() - t0) * 1000, 2)
            self._trace(rec)

    async def _dispatch(self, task: AgentTask, belt: ToolBelt, payload: dict) -> tuple[dict, int, list]:
        cfg = {"recursion_limit": min(25, task.max_steps + 5), "configurable": {"thread_id": task.task_id}}
        nt = self.node_timeout_s
        if task.job_type == "investigation":
            deps = GraphDeps(
                toolbelt=belt,
                provider=self.provider,
                token_budget=task.token_budget,
                **({"node_timeout_s": nt} if nt else {}),
            )
            graph = build_investigation_graph(deps, checkpointer=self.checkpointer or InMemorySaver())
            state = await graph.ainvoke(
                {
                    "investigation_id": task.task_id,
                    "tenant_id": task.tenant_id,
                    "requester_id": task.actor_id,
                    "question": payload.get("question", ""),
                    "scope": payload.get("scope") or {},
                    "max_steps": task.max_steps,
                    "step_count": 0,
                    "trace": [],
                },
                config=cfg,
            )
            return state["report"], state.get("step_count", 0), state.get("trace", [])

        tenant = task.tenant_id

        async def registry(_s):
            return {"output": {"tools": await belt.call("registry.read", tenant_id=tenant)}}

        if task.job_type == "tool_inventory":
            steps = [
                ("registry_read", registry),
                ("inventory", lambda s: _done(analyze_inventory(tenant, s["output"]["tools"]).model_dump())),
            ]
        elif task.job_type == "threat_model":
            steps = [
                ("registry_read", registry),
                (
                    "threat_model",
                    lambda s: _done(
                        build_threat_model(
                            tenant, s["output"]["tools"], payload.get("agents", [])
                        ).model_dump()
                    ),
                ),
            ]
        elif task.job_type == "policy_review":

            async def policy(s):
                return {"output": {**s["output"], "bundle": await belt.call("policy.read", tenant_id=tenant)}}

            steps = [
                ("registry_read", registry),
                ("policy_read", policy),
                (
                    "policy_analyst",
                    lambda s: _done(
                        review_policy(
                            tenant, s["output"]["bundle"], s["output"]["tools"], payload.get("agents", [])
                        ).model_dump()
                    ),
                ),
            ]
        elif task.job_type == "approval_brief":

            async def load(_s):
                return {
                    "output": {
                        "approval": await belt.call(
                            "approval.read", tenant_id=tenant, approval_id=payload.get("approval_id")
                        )
                    }
                }

            steps = [
                ("load_approval", load),
                ("brief", lambda s: _done(build_brief(s["output"]["approval"]).model_dump())),
            ]
        elif task.job_type == "evaluation":

            async def run_cases(_s):
                return {"output": await belt.call("eval.run", **payload)}

            steps = [("run_cases", run_cases)]
        else:  # pragma: no cover - Literal type prevents this
            raise ValueError(task.job_type)
        graph = build_simple_graph(
            steps, **({"node_timeout_s": nt} if nt else {}), checkpointer=self.checkpointer or InMemorySaver()
        )
        state = await graph.ainvoke(
            {
                "tenant_id": tenant,
                "input": payload,
                "max_steps": task.max_steps,
                "output": {},
                "step_count": 0,
                "trace": [],
            },
            config=cfg,
        )
        return state["output"], state.get("step_count", 0), state.get("trace", [])


async def _done(result: dict) -> dict:
    return {"output": result}
