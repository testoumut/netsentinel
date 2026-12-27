FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    libpcap-dev \
    iptables \
    tcpdump \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY pyproject.toml requirements.txt README.md ./
RUN pip install --no-cache-dir -r requirements.txt

COPY netsentinel/ ./netsentinel/
COPY benchmarks/ ./benchmarks/

RUN mkdir -p /app/logs/evidence

EXPOSE 8000

ENTRYPOINT ["python", "-m", "netsentinel.run"]
CMD ["-i", "eth0"]
