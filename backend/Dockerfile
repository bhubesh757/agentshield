# AgentShield backend image (owner: kenji). Build context = repo root:
#   docker build -f backend/Dockerfile -t agentshield-api .
# Used by the api, migrate, demo-agent and bypass-check services.
# No secrets are baked in: everything sensitive comes from the environment at run time.

FROM python:3.11-slim-bookworm AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH
COPY backend/pyproject.toml /src/backend/pyproject.toml
COPY backend/agentshield /src/backend/agentshield
RUN pip install /src/backend

FROM python:3.11-slim-bookworm AS runtime
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    AGENTSHIELD_REPO_ROOT=/app
RUN groupadd --system --gid 10001 agentshield \
 && useradd --system --uid 10001 --gid agentshield --home-dir /app --shell /usr/sbin/nologin agentshield
COPY --from=builder /opt/venv /opt/venv
WORKDIR /app
# Migrations + alembic.ini live in backend/; data files at repo root (D-001 layout).
COPY --chown=root:root backend/ /app/backend/
COPY --chown=root:root seed/ /app/seed/
COPY --chown=root:root policies/ /app/policies/
COPY --chown=root:root evals/ /app/evals/
COPY --chown=root:root mock_mcp/ /app/mock_mcp/
COPY --chown=root:root demo/ /app/demo/
# Code is root-owned and read-only for the runtime user.
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=5 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/ready', timeout=2).status == 200 else 1)"
CMD ["uvicorn", "agentshield.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
