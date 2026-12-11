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
# DISTROLESS RUNTIME (2026-12-07): the production stage moved from
# debian:bookworm-slim to gcr.io/distroless/static-debian12:nonroot. The
# binary is CGO_ENABLED=0 static Go — it links none of the base image's
# system libraries, so the entire system-library CVE class (glibc, openssl,
# libseccomp, PAM, libstdc++, xz advisories flagged by code scanning on the
# shipped SBOM) is eliminated at the root rather than chased per-distro.
# Distroless ships no shell, no package manager, no wget — the in-image
# HEALTHCHECK was removed with this change; health probing is owned by the
# orchestrator (k8s liveness/readiness probes against :8081/healthz, or
# docker --health-cmd from the host). All filesystem prep (user ownership,
# writable dirs) happens in the builder stage because the runtime stage has
# no shell to run mkdir/chown.
#
# Hardening:
#   - Production stage runs as non-root (distroless nonroot, UID 65532).
#   - Read-only runtime surface: no shell, no package manager, no tools.
#   - TLS trust via distroless-static's bundled ca-certificates.
# =========================================================================

# Builder stage: Go on Debian bookworm (pure Go, no CGO).
FROM golang:1.27.5-bookworm AS builder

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

# --- Filesystem prep for the distroless runtime (no shell there) ---
# Writable data skeleton: /data is the single writable volume (audits,
# certs, logs); /app/certs kept for legacy cert path resolution. The ML
# model directory is a legacy mount point (ML withdrawn — kept only so
# existing volume mounts do not break). distroless nonroot runs as
# UID 65532 — everything writable must be owned by it, prepared here in
# the builder where a shell exists.
RUN mkdir -p /data-skel/certs /data-skel/audit /data-skel/logs \
        /app-skel/certs /ml-models && \
    chown -R 65532:65532 /data-skel /app-skel /ml-models

# Production stage: distroless static — no shell, no package manager,
# no system libraries the static binary doesn't embed itself.
FROM gcr.io/distroless/static-debian12:nonroot

# Copy binary and UI assets
COPY --from=builder /aegisgate-platform /usr/local/bin/aegisgate-platform
COPY --from=builder /build/aegisgate-platform/ui/frontend /opt/aegisgate-platform/ui/frontend

# Copy default Community tier config (embedded in binary, but also available on disk)
COPY --from=builder /build/aegisgate-platform/configs/community.yaml /opt/aegisgate-platform/configs/community.yaml

# Writable directories (owned by the nonroot runtime user, UID 65532)
COPY --from=builder --chown=65532:65532 /data-skel /data
COPY --from=builder --chown=65532:65532 /app-skel /app

# Legacy ML model mount point (owned by the nonroot runtime user)
COPY --from=builder --chown=65532:65532 /ml-models /opt/aegisgate-platform/pkg/ml/models

# Expose ports: 8080 (HTTP), 8081 (dashboard), 8443 (HTTPS)
EXPOSE 8080 8081 8443

# Single writable volume for audit logs, certificates, etc.
VOLUME ["/data"]

# Set working directory to the writable volume so cert/audit paths resolve
WORKDIR /data

# Explicit non-root runtime user (matches distroless nonroot UID 65532);
# documents the posture for auditors and guards future base-image edits.
USER 65532:65532

ENTRYPOINT ["/usr/local/bin/aegisgate-platform"]
