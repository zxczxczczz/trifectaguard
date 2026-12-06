FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.11 /uv /bin/uv

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TG_PORT=8000 \
    TG_LOG_LEVEL=INFO

COPY pyproject.toml uv.lock ./
COPY packages ./packages
COPY apps/mcp-server ./apps/mcp-server

RUN uv sync --frozen --no-dev --package tg-mcp-server

EXPOSE 8000
CMD ["uv", "run", "--no-sync", "--package", "tg-mcp-server", "python", "-m", "tg_mcp_server.server"]
