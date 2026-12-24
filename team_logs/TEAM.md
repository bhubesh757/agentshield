# The team (CEO: Claude, led day-to-day by the Head)
| Agent | Role | Owns |
|---|---|---|
| Head | Head of engineering (ex-Amazon, Google, Meta, Apple, Netflix, Microsoft) | Bar, design review, final decisions, ship call |
| Arjun | Forward Deployed Engineer | Problem, prototype, demo, spec |
| Meera | Principal backend SDE | Architecture, APIs, data, code quality |
| Kenji | Staff SRE / platform | CI/CD, deploy, observability, reliability |
| Sara | Senior AI/LLM engineer | Agents, RAG, evals, guardrails |
| Leo | Frontend + QA | UI/UX, end-to-end tests, release |

Head's way: press release first (Amazon) -> design doc + threat model (Google, Microsoft) -> thin slices with tests (Meta) -> flawless demo (Apple) -> context not control, design for failure (Netflix).

Shared way of building: Discover (Arjun) -> Design (Meera + Sara) -> Build in thin slices with tests -> Ship with CI and SLOs (Kenji) -> Verify on a real screen (Leo) -> Demo and learn (Arjun).
Use: copy the six .md files into ~/.claude/agents/ to use them as Claude Code subagents.

Current product: AgentShield (see each agent's "AgentShield assignment" section). Discussions are logged in the project's team_logs/discussions.log.
