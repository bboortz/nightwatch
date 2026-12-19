# syntax=docker/dockerfile:1
#
# nightwatch container: the stdlib-only package plus the optional external scanners
# (subfinder, testssl.sh, ssh-audit) and the system tools testssl.sh needs.
#
#   docker build -t nightwatch:local .
#   docker run --rm -v "$PWD/config:/app/config" -v "$PWD/out:/app/out" -v "$PWD/data:/app/data" \
#       nightwatch:local run benni.tech
#
# The config (with the [[allowlist]] consent entries) is never baked into the image: mount it.
# Results land in /app/data and /app/out (relative to the config dir's parent, i.e. /app).

ARG PYTHON_IMAGE=python:3.12-alpine

# ---------------------------------------------------------------- stage 1: fetch pinned scanners
FROM ${PYTHON_IMAGE} AS tools
ARG TARGETARCH=amd64
ARG SUBFINDER_VERSION=2.17.0
ARG SUBFINDER_SHA256_AMD64=a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37
ARG SUBFINDER_SHA256_ARM64=24913d49dddc1d3a5e99a4a7580da5be980959b9415b96f52c4f7f4124392190
ARG TESTSSL_VERSION=3.2.5
ARG TESTSSL_SHA256=23bb53d50ae093b89631e9fff547c087f632bf35f7a3d7dc78dd4ffff56cd779
ARG SSH_AUDIT_VERSION=3.9.0
ARG SSH_AUDIT_SHA256=3dad48d4678e0de31f6332cc7674f9d7dd1805f86babf3796f41c2fd879cb812

RUN apk add --no-cache curl unzip
WORKDIR /build
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) sum="$SUBFINDER_SHA256_AMD64" ;; \
      arm64) sum="$SUBFINDER_SHA256_ARM64" ;; \
      *) echo "unsupported arch $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    curl -sSfLo subfinder.zip \
      "https://github.com/projectdiscovery/subfinder/releases/download/v${SUBFINDER_VERSION}/subfinder_${SUBFINDER_VERSION}_linux_${TARGETARCH}.zip"; \
    echo "$sum  subfinder.zip" | sha256sum -c -; \
    mkdir -p /opt/bin && unzip -o subfinder.zip subfinder -d /opt/bin; \
    curl -sSfLo testssl.tar.gz "https://github.com/testssl/testssl.sh/archive/refs/tags/v${TESTSSL_VERSION}.tar.gz"; \
    echo "$TESTSSL_SHA256  testssl.tar.gz" | sha256sum -c -; \
    mkdir -p /opt/testssl && tar -xzf testssl.tar.gz -C /opt/testssl --strip-components=1; \
    echo "ssh-audit==${SSH_AUDIT_VERSION} --hash=sha256:${SSH_AUDIT_SHA256}" > req.txt; \
    pip install --no-cache-dir --require-hashes --no-deps --target /opt/ssh-audit -r req.txt

# ---------------------------------------------------------------- stage 2: runtime
FROM ${PYTHON_IMAGE}
LABEL org.opencontainers.image.source="https://github.com/bboortz/nightwatch" \
      org.opencontainers.image.description="Non-intrusive, allowlist-only exposure check (EN/DE report)" \
      org.opencontainers.image.licenses="MIT"

# testssl.sh needs bash, openssl, ps, hexdump and a DNS client (dig)
RUN apk add --no-cache bash openssl procps util-linux-misc bind-tools coreutils ca-certificates

COPY --from=tools /opt/bin/subfinder /usr/local/bin/subfinder
COPY --from=tools /opt/testssl /opt/testssl
COPY --from=tools /opt/ssh-audit /opt/ssh-audit
RUN ln -s /opt/testssl/testssl.sh /usr/local/bin/testssl.sh \
 && printf '#!/bin/sh\nexec env PYTHONPATH=/opt/ssh-audit python3 -m ssh_audit "$@"\n' > /usr/local/bin/ssh-audit \
 && chmod 0755 /usr/local/bin/ssh-audit

RUN addgroup -S nightwatch && adduser -S -G nightwatch -h /app nightwatch
WORKDIR /app
COPY nightwatch/ /app/nightwatch/
RUN mkdir -p /app/config /app/data /app/out /app/cache && chown -R nightwatch:nightwatch /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app
USER nightwatch
ENTRYPOINT ["python", "-m", "nightwatch"]
CMD ["--help"]
