FROM python:3.13-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.13.10 /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
# Dependencies first, so they stay cached while only the code changes.
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project
COPY README.md LICENSE ./
COPY src ./src
RUN uv sync --locked --no-dev --no-editable

FROM python:3.13-slim
LABEL org.opencontainers.image.source="https://github.com/pypb/vlogdigest" \
      org.opencontainers.image.description="Daily digest of what changed in your VictoriaLogs logs" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /app/.venv /app/.venv
USER 65534:65534
ENV PATH=/app/.venv/bin:$PATH VLOGDIGEST_CONFIG=/config/config.yaml PYTHONUNBUFFERED=1
ENTRYPOINT ["vlogdigest"]
