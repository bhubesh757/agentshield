# PRESS RELEASE (Working Backwards draft — Head of Teamio)

**AgentShield: the firewall for autonomous AI agents. Open source, runs on a laptop.**

AI agents now hold keys to terminals, databases, email and cloud APIs through MCP tools. Today, nobody can answer
"which agent called what, with which arguments, under whose authority — and who allowed it?"

AgentShield sits between agents and their tools. Every tool call passes one gateway that checks the agent's identity,
validates the arguments, runs a deterministic default-deny policy and returns ALLOW, DENY or REQUIRE_APPROVAL with the
exact rule that fired. Risky actions wait for a human, and the approval works once, expires, and is bound to the exact
action — change one argument and it is void. Secrets are redacted before anything is stored. Every decision lands in a
tamper-evident, tenant-scoped audit trail, and a team of AI security analysts explains what happened, citing event IDs,
without ever being able to change a decision.

"AgentShield doesn't trust the agent's reasoning. It controls the boundary where reasoning turns into action."

`docker compose up` → a dashboard with a live demo agent trying safe, suspicious and destructive calls.

## FAQ
- **Is an LLM deciding what is allowed?** No. A deterministic policy engine decides. LLM agents only advise.
- **What if AgentShield is down?** High-risk calls fail closed.
- **Can an agent skip the gateway?** In the secured deployment the protected tool server has no route except through the gateway.
- **Does it need a paid API?** No. It runs fully local; Ollama is optional and a deterministic fallback is built in.
