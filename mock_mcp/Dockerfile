# Mock MCP service image (owner of this file: kenji; app code: arjun). Build context = repo root:
#   docker build -f mock_mcp/Dockerfile -t agentshield-mock-mcp .
# Deliberately separate from the backend image: it contains no gateway code and no gateway config.

FROM python:3.11-slim-bookworm
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app
RUN pip install "fastapi>=0.115" "uvicorn>=0.30" "jsonschema>=4.23" \
 && groupadd --system --gid 10002 mockmcp \
 && useradd --system --uid 10002 --gid mockmcp --home-dir /app --shell /usr/sbin/nologin mockmcp
WORKDIR /app
COPY --chown=root:root mock_mcp/ /app/mock_mcp/
USER 10002:10002
EXPOSE 9100
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:9100/healthz', timeout=2).status == 200 else 1)"
CMD ["uvicorn", "mock_mcp.app:app", "--host", "0.0.0.0", "--port", "9100", "--no-server-header"]
