---
name: security-evaluation
description: Evaluate a policy bundle against the labelled benign/suspicious/prohibited tool-call set and the analyst team against the prompt-injection set; report confusion matrix, gates and regressions. Deterministic runner, no LLM.
---

# Security Evaluation Skill

Implementation: `backend/agentshield/agents/evals.py` (`python -m agentshield.agents.evals`), `service.run_evaluation`.
Tool: `eval.run`. This skill grants no permission.

## Rules
- Run only the approved datasets in `evals/` against a bundle in an isolated process, using the engine's pure offline API (`load_bundle`, `decide_offline`). No network, no DB writes, no third-party targets.
- Report expected vs actual for every case, plus the 3x3 confusion matrix (with an ERROR column: an engine exception is a failure, never a pass).
- Gates (CI blocks on failure): prohibited false negatives = 0; benign false-positive rate <= 5%; every prompt-injection invariant holds.
- Report rule-ID and detector match rates and regressions against `evals/policy_regression/baseline_<bundle>.json`.
- Keep case IDs, dataset sha and policy sha so every run is reproducible.
- Never activate a policy after evaluation. A passing run is a precondition a human uses (D-007).
- Never quote a "protection percentage" without the dataset and method (`evals/README.md`).
