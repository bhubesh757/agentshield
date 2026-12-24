---
name: agent-manager
description: Route an analyst job to its fixed workflow by job_type, enforce the AgentTask contract (allowed tools, steps, timeout, token budget, output schema) and write an orchestration trace. Deterministic router, no LLM planner.
---

# Agent Manager Skill

Implementation: `backend/agentshield/agents/manager.py`. Input: `AgentTask`. This skill grants no permission.

## Procedure
1. Validate the `AgentTask`: `task_id`, `tenant_id`, `actor_id`, `job_type`, `allowed_tools`, `max_steps`, `timeout_s`, `token_budget`, `output_schema`.
2. Look up the job's required read-only tools: investigation -> audit.read + registry.read; tool_inventory and threat_model -> registry.read; policy_review -> policy.read + registry.read; approval_brief -> approval.read; evaluation -> eval.run. If any required tool is missing from `allowed_tools`, refuse. Never widen the allowlist.
3. Build a ToolBelt with exactly (allowed AND required) tools. Write tools do not exist in the catalogue.
4. Run the job's static graph with the step counter, `recursion_limit` and whole-job timeout. `token_budget` caps the optional narrate prompt (the LLM is skipped below 1500 tokens).
5. Require the declared output schema (Pydantic, `extra="forbid"`).
6. Append one trace record per task (status, steps, nodes, tool calls, elapsed) to `orchestration_trace.jsonl` in the state dir (`AGENTSHIELD_AGENT_STATE_DIR`, else `AGENTSHIELD_CHECKPOINT_DIR`, else `<tmp>/agentshield`), including refused, failed and timed-out tasks.

## Rules
- The plan is static per job type. The question or any data never selects nodes or tools.
- On a limit hit or disagreement, fail closed and escalate to a human. Never relax a control to finish a job.
- The manager has no decision authority. Its outputs are advisory and never reach the policy engine.
