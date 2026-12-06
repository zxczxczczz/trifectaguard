FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.11 /uv /uvx /usr/local/bin/

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    git \
    jq \
    less \
    procps \
    ripgrep \
    unzip \
    xz-utils \
    && rm -rf /var/lib/apt/lists/*

# Non-root user for isolated agent execution
RUN useradd -m -s /bin/bash -u 1000 dev \
    && mkdir -p /workspace /workspace/.venv /home/dev/.gemini /home/dev/.local/bin /home/dev/.cache/uv \
    && chown -R dev:dev /workspace /home/dev

ENV PATH="/home/dev/.local/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_LINK_MODE=copy \
    UV_CACHE_DIR=/home/dev/.cache/uv \
    TG_PORT=8000 \
    TG_LOG_LEVEL=DEBUG

USER dev
WORKDIR /workspace

RUN curl -fsSL https://antigravity.google/cli/install.sh | bash \
    && git config --global --add safe.directory /workspace \
    && git config --global init.defaultBranch main

CMD ["bash"]
