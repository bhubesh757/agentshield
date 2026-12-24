"""HS256 JWTs. Identity (sub, tenant_id, role, agent_id) is taken ONLY from a verified token."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from typing import Any

import bcrypt
import jwt

ROLES = ("admin", "approver", "analyst", "agent")
ISSUER = "agentshield"


@dataclass(frozen=True)
class Principal:
    sub: str
    tenant_id: uuid.UUID
    role: str
    agent_id: uuid.UUID | None
    step_up: bool
    iat: int
    jti: str
    email: str | None = None
    minted_by: str | None = None  # agent tokens: user id of the admin who minted it (D-028)

    @property
    def is_agent(self) -> bool:
        return self.role == "agent"

    @property
    def user_id(self) -> uuid.UUID | None:
        return None if self.is_agent else uuid.UUID(self.sub)

    @property
    def actor_type(self) -> str:
        return "agent" if self.is_agent else "user"


def issue_token(secret: str, *, sub: str, tenant_id: uuid.UUID, role: str, ttl: int,
                agent_id: uuid.UUID | None = None, step_up: bool = False, email: str | None = None,
                minted_by: uuid.UUID | None = None) -> str:
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": ISSUER, "sub": sub, "tenant_id": str(tenant_id), "role": role,
        "iat": now, "exp": now + ttl, "jti": uuid.uuid4().hex,
    }
    if agent_id is not None:
        claims["agent_id"] = str(agent_id)
    if step_up:
        claims["step_up"] = True
    if email:
        claims["email"] = email
    if minted_by is not None:
        claims["minted_by"] = str(minted_by)
    return jwt.encode(claims, secret, algorithm="HS256")


class TokenError(Exception):
    pass


def decode_token(secret: str, token: str) -> Principal:
    try:
        c = jwt.decode(token, secret, algorithms=["HS256"], issuer=ISSUER,
                       options={"require": ["exp", "iat", "sub", "jti", "iss"]})
    except jwt.PyJWTError as exc:
        raise TokenError(type(exc).__name__) from None
    role = c.get("role")
    if role not in ROLES:
        raise TokenError("bad role")
    try:
        tenant_id = uuid.UUID(str(c.get("tenant_id")))
        agent_id = uuid.UUID(str(c["agent_id"])) if c.get("agent_id") else None
        minted_by = str(uuid.UUID(str(c["minted_by"]))) if c.get("minted_by") else None
        if role == "agent":
            if agent_id is None or c["sub"] != f"agent:{agent_id}":
                raise TokenError("agent token without agent_id")
        else:
            uuid.UUID(str(c["sub"]))
            if agent_id is not None or minted_by is not None:
                raise TokenError("user token with agent claims")
    except (ValueError, KeyError):
        raise TokenError("malformed claims") from None
    return Principal(sub=str(c["sub"]), tenant_id=tenant_id, role=role, agent_id=agent_id,
                     step_up=c.get("step_up") is True, iat=int(c["iat"]), jti=str(c["jti"]), email=c.get("email"),
                     minted_by=minted_by)


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8")[:72], bcrypt.gensalt(rounds=10)).decode()


_DUMMY_HASH = bcrypt.hashpw(b"timing-equaliser", bcrypt.gensalt(rounds=10))


def verify_password(password: str, password_hash: str | None) -> bool:
    if not password_hash:
        bcrypt.checkpw(password.encode("utf-8")[:72], _DUMMY_HASH)
        return False
    try:
        return bcrypt.checkpw(password.encode("utf-8")[:72], password_hash.encode())
    except ValueError:
        return False
