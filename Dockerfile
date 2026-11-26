# =========================================================================
# AegisGate Security Platform — Multi-stage Production Build
# Build:  docker build -t aegisgate-platform:latest .
# Run:    docker run -p 8080:8080 -p 8081:8081 -p 8443:8443 aegisgate-platform:latest
#
# Self-contained: upstream packages vendored in ./upstream/
# No external repositories required at build time.
# Zero-config: binary runs with no config file, no environment variables.
# All defaults are embedded. Override with --config, --tier, or env vars.
# Data persistence: mount /data volume for audit logs, certificates, etc.
#
# WITHDRAWN 2026-11-23: the neural ML detector is hard-disabled in code;
# no ML detection runs and no model is loaded at runtime. See docs/ML-WITHDRAWN.md.
# ORT EXCISED 2026-11-26 (user-approved): ONNX Runtime is removed from the
# build entirely — CGO_ENABLED=0 pure-Go build, no ORT download (the
# upstream microsoft/onnxruntime release URLs are dead, gotcha #280). If a
# future retrained model needs native inference, prefer the Go-native
# Phase 4b constraint (no CGO, no vendored native libs).
#
# Uses Debian bookworm-slim base (not Alpine) for glibc compatibility of the
# production stage tooling (wget healthcheck). The ~67MB size increase over
# Alpine is acceptable for a production security platform.
#
# Hardening:
#   - Production stage runs as non-root via USER appuser.
#   - HEALTHCHECK directive is set to hit the dashboard's /health endpoint.
#   - Only ca-certificates and wget added (minimal attack surface, wget needed for HEALTHCHECK).
#   - gnutls, bash, perl-base, and apt purged in single RUN to eliminate CVEs and reduce image size.
# =========================================================================

# Builder stage: Go on Debian bookworm (pure Go, no CGO).
FROM golang:1.27.4-bookworm AS builder

# Install build tools (git for VCS stamping; no gcc needed — CGO disabled).
RUN apt-get update && apt-get install -y --no-install-recommends \
        git ca-certificates && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Build-time arguments for version injection
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown

# Copy the self-contained platform source (includes vendored upstream packages)
COPY . ./aegisgate-platform/

# Pure-Go build (CGO disabled — ORT excised 2026-11-26, ML withdrawn)
WORKDIR /build/aegisgate-platform
ENV CGO_ENABLED=0
RUN go build \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildDate=${BUILD_DATE}" \
    -o /aegisgate-platform ./cmd/aegisgate-platform

# Production stage: minimal Debian bookworm-slim.
FROM debian:bookworm-slim

# Install runtime dependencies: ca-certificates (TLS), wget (healthcheck only).
# Then purge non-essential packages to reduce attack surface (bash, perl-base, gnutls, apt).
# apt-get upgrade pulls in security patches for base image packages.
# Note: apt depends on libgnutls30, so apt must be purged alongside gnutls.
# autoremove runs BEFORE apt is purged. All apt operations in one RUN to avoid
# DS-0017 (apt-get update must be paired with apt-get install) and to minimize layers.
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends \
        ca-certificates wget && \
    apt-get autoremove -y && \
    apt-get purge -y --allow-remove-essential bash perl-base \
        gnutls-bin libgnutls30 libgnutlsxx30 gnutls-doc apt && \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/* /var/log/* && \
    useradd -m -s /usr/sbin/nologin appuser

# Copy binary and UI assets
COPY --from=builder /aegisgate-platform /usr/local/bin/aegisgate-platform
COPY --from=builder /build/aegisgate-platform/ui/frontend /opt/aegisgate-platform/ui/frontend

# Create ML model directory (legacy mount point; ML is withdrawn and no model
# is loaded — directory kept only so existing volume mounts do not break).
RUN mkdir -p /opt/aegisgate-platform/pkg/ml/models

# Create writable data directories (audits, certs, logs)
# /data is the single writable volume — everything else is read-only
RUN mkdir -p /data/certs /data/audit /data/logs /app/certs && \
    chown -R appuser:appuser /data /app/certs

# Copy default Community tier config (embedded in binary, but also available on disk)
COPY --from=builder /build/aegisgate-platform/configs/community.yaml /opt/aegisgate-platform/configs/community.yaml

# Run as non-root user (shell disabled via /usr/sbin/nologin)
USER appuser

# Expose ports: 8080 (HTTP), 8081 (dashboard), 8443 (HTTPS)
EXPOSE 8080 8081 8443

# Health check hits the dashboard health endpoint
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget -q --spider http://localhost:8081/healthz || exit 1

# Single writable volume for audit logs, certificates, etc.
VOLUME ["/data"]

# Set working directory to the writable volume so cert/audit paths resolve
WORKDIR /data

ENTRYPOINT ["/usr/local/bin/aegisgate-platform"]