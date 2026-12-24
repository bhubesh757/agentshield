"""Async engine + tenant-scoped transactions.

Every unit of work runs inside `tenant_tx(db, tenant_id)`: one transaction with
`set_config('app.tenant_id', <id>, true)` (SET LOCAL) so Postgres RLS applies as defence in
depth. Repository code still filters by tenant_id explicitly on every query.
Audit events appended in the transaction are published to the SSE bus only after COMMIT.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

from agentshield.config import Settings, with_driver


class Database:
    def __init__(self, settings: Settings, bus: Any = None) -> None:
        self.engine: AsyncEngine = create_async_engine(
            with_driver(settings.DATABASE_URL, "asyncpg"),
            pool_size=settings.DB_POOL_SIZE,
            pool_pre_ping=True,
        )
        self.sessionmaker = async_sessionmaker(self.engine, expire_on_commit=False)
        self.bus = bus

    async def dispose(self) -> None:
        await self.engine.dispose()

    @asynccontextmanager
    async def tenant_tx(self, tenant_id: uuid.UUID | str) -> AsyncIterator[AsyncSession]:
        tid = str(uuid.UUID(str(tenant_id)))  # validates: never interpolate untrusted text
        async with self.sessionmaker() as session:
            session.info["pending_events"] = []
            async with session.begin():
                await session.execute(text("SELECT set_config('app.tenant_id', :t, true)"), {"t": tid})
                yield session
            events = session.info.get("pending_events") or []
        if self.bus is not None:
            for ev in events:
                self.bus.publish(ev)

    @asynccontextmanager
    async def unscoped_tx(self) -> AsyncIterator[AsyncSession]:
        """No tenant set: RLS hides all tenant rows. Only for SECURITY DEFINER lookups (login, /ready)."""
        async with self.sessionmaker() as session, session.begin():
            yield session
