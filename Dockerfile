# syntax=docker/dockerfile:1

# --- Stage 1: Build wheels and C++20 core without polluting runtime layer ---
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

RUN apt-get update \
    && apt-get install -y --no-install-recommends g++ make \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml README.md ./
COPY netsentinel ./netsentinel
COPY native ./native

RUN make -C native clean \
    && make -C native \
    && pip wheel --no-cache-dir --wheel-dir /wheels .

# --- Stage 2: Minimal hardened non-root runtime ---
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    NETSENTINEL_WEB_HOST=0.0.0.0 \
    NETSENTINEL_WEB_PORT=8000 \
    NETSENTINEL_NATIVE_LIB=/app/native/libnetsentinel_core.so

WORKDIR /app

COPY --from=builder /wheels /wheels
COPY --from=builder /build/native/libnetsentinel_core.so /app/native/libnetsentinel_core.so
RUN pip install --no-cache-dir --no-index --find-links=/wheels netsentinel \
    && rm -rf /wheels

# Bundle synthetic lab fixtures (IOCs, custom rules, sample EVE) for rootless demos
COPY sample_pcaps/sample_iocs.json sample_pcaps/sample_rules.json sample_pcaps/sample_eve.json /app/sample_pcaps/

# Create dedicated non-root user and writable runtime directories
RUN groupadd --system netsentinel \
    && useradd --system --gid netsentinel --create-home --home-dir /home/netsentinel --shell /usr/sbin/nologin netsentinel \
    && mkdir -p /app/logs /app/data /app/models \
    && chown -R netsentinel:netsentinel /app /home/netsentinel

USER netsentinel

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)"]

CMD ["python", "-m", "netsentinel.run", "--demo", "--profile", "lab"]
