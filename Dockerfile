FROM python:3.13-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip wheel --no-cache-dir --wheel-dir /wheels .

FROM python:3.13-slim
LABEL org.opencontainers.image.source="https://github.com/pypb/vlogdigest" \
      org.opencontainers.image.description="Daily digest of what changed in your VictoriaLogs logs" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir /wheels/*.whl && rm -rf /wheels
USER 65534:65534
ENV VLOGDIGEST_CONFIG=/config/config.yaml PYTHONUNBUFFERED=1
ENTRYPOINT ["vlogdigest"]
