FROM python:3.12-slim AS base

RUN apt-get update && \
    apt-get install -y --no-install-recommends dnsutils && \
    rm -rf /var/lib/apt/lists/*

RUN groupadd -r rekonx && useradd -r -g rekonx -m rekonx

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY rekonx/ ./rekonx/

RUN pip install --no-cache-dir .

USER rekonx

ENTRYPOINT ["rekonx"]
CMD ["--help"]
