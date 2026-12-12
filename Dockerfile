# syntax=docker/dockerfile:1

# The package is pure Python, so the wheel is built once on the build platform.
FROM --platform=$BUILDPLATFORM python:3.13-alpine AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY proxy_pool ./proxy_pool
RUN pip wheel --no-cache-dir --no-deps --wheel-dir /wheels .

FROM python:3.13-alpine
LABEL org.opencontainers.image.title="proxy-pool" \
      org.opencontainers.image.description="A live pool of free public proxies behind a single HTTP and SOCKS5 address" \
      org.opencontainers.image.source="https://github.com/zxibizz/proxy-pool" \
      org.opencontainers.image.licenses="MIT"
ENV PYTHONDONTWRITEBYTECODE=1
RUN --mount=type=bind,from=build,source=/wheels,target=/wheels \
    pip install --no-cache-dir --no-deps /wheels/*.whl
# For STATE_FILE: a new volume mounted here takes this owner
RUN mkdir /data && chown 65534:65534 /data
USER 65534:65534
EXPOSE 8080 9100
# Shell form on purpose: METRICS_PORT is expanded when the check runs.
# hadolint ignore=DL3025
HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
    CMD python3 -I -c "import sys, urllib.request as r; r.build_opener(r.ProxyHandler({})).open(sys.argv[1], timeout=5)" "http://127.0.0.1:${METRICS_PORT:-9100}/status"
CMD ["python3", "-I", "-u", "-m", "proxy_pool"]
