"""Read-only tools available to analyst nodes, gated by the task's allowed_tools.

There is no write tool in this catalogue: no audit write, no approval decision, no policy
activation, no MCP tool execution. Every call (and every refused call) is recorded so tests and
evals can assert that untrusted text never caused a tool call.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

READ_ONLY_TOOLS = frozenset({"audit.read", "registry.read", "policy.read", "approval.read", "eval.run"})


class ToolNotAllowed(PermissionError):
    pass


@dataclass
class ToolBelt:
    allowed: frozenset[str]
    impls: dict[str, Callable[..., Awaitable[Any]]] = field(default_factory=dict)
    calls: list[dict] = field(default_factory=list)

    def __post_init__(self) -> None:
        unknown = set(self.allowed) - READ_ONLY_TOOLS
        if unknown:
            raise ToolNotAllowed(f"not a read-only analyst tool: {sorted(unknown)}")

    async def call(self, name: str, **kwargs: Any) -> Any:
        if name not in self.allowed or name not in self.impls:
            self.calls.append({"tool": name, "allowed": False})
            raise ToolNotAllowed(name)
        self.calls.append({"tool": name, "allowed": True})
        return await self.impls[name](**kwargs)
