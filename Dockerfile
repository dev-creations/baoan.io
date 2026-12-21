# syntax=docker/dockerfile:1

# 1. Build React/Vite Dashboard UI (runs once natively on host BUILDPLATFORM)
FROM --platform=$BUILDPLATFORM node:26-alpine AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN --mount=type=cache,id=npm,target=/root/.npm \
    npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# 2. Download Go modules once into shared BuildKit cache (host BUILDPLATFORM)
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS go-deps
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,id=gomod,target=/go/pkg/mod \
    go mod download

# 3. Cross-compile isolated Radar scanner binary (zero DB / zero master-key dependencies)
FROM go-deps AS scanner-builder
ARG TARGETOS=linux
ARG TARGETARCH
COPY cmd/scanner/ ./cmd/scanner/
COPY internal/ ./internal/
RUN --mount=type=cache,id=gomod,target=/go/pkg/mod \
    --mount=type=cache,id=gobuild-${TARGETOS}-${TARGETARCH},target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/baoan-scanner ./cmd/scanner

# 4. Cross-compile Server binary (embeds built web UI)
FROM go-deps AS server-builder
ARG TARGETOS=linux
ARG TARGETARCH
COPY cmd/server/ ./cmd/server/
COPY internal/ ./internal/
COPY --from=web-builder /src/internal/webui/dist ./internal/webui/dist
RUN --mount=type=cache,id=gomod,target=/go/pkg/mod \
    --mount=type=cache,id=gobuild-${TARGETOS}-${TARGETARCH},target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/baoan-server ./cmd/server

# 5. Prepare writable /data mount point for distroless nonroot (UID/GID 65532)
FROM --platform=$BUILDPLATFORM alpine:3.25 AS rootfs-prep
RUN mkdir -p /rootfs/data/synced && \
    chmod 0700 /rootfs/data /rootfs/data/synced && \
    chown -R 65532:65532 /rootfs/data

# 6. Optional devtarget builder (stdlib-only; skipped when building production or scanner)
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS devtarget-builder
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
COPY go.mod ./
COPY cmd/devtarget/ ./cmd/devtarget/
RUN --mount=type=cache,id=gobuild-${TARGETOS}-${TARGETARCH},target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/baoan-devtarget ./cmd/devtarget

# Optional stage used only by docker-compose.yml (--profile dev) for local testing
FROM gcr.io/distroless/static-debian12:nonroot AS devtarget
COPY --from=devtarget-builder /out/baoan-devtarget /usr/local/bin/baoan-devtarget
EXPOSE 9090
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/baoan-devtarget"]

# 7. Dedicated Isolated Radar Scanner Image (published as devcreations/baoan-scanner)
# Minimal Alpine runtime with ONLY ca-certificates, git, and baoan-scanner (no wget, no tzdata, no secrets).
FROM alpine:3.25 AS scanner
LABEL org.opencontainers.image.title="Baoan Radar Scanner" \
      org.opencontainers.image.description="Isolated, zero-secret Radar Git repository scanner sidecar and Kubernetes Job image" \
      org.opencontainers.image.licenses="MIT"

# Use -H so BusyBox adduser does not chmod /tmp to 2755 (which Docker/runc tmpfs mounts inherit as root:root 2755).
RUN apk add --no-cache ca-certificates git && \
    addgroup -S -g 65532 baoan && adduser -S -H -u 65532 -G baoan -h /tmp baoan && \
    chmod 1777 /tmp

COPY --from=scanner-builder /out/baoan-scanner /usr/local/bin/baoan-scanner

ENV BAOAN_SCANNER_ADDR=:8090
EXPOSE 8090

USER 65532:65532

HEALTHCHECK --interval=15s --timeout=5s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/baoan-scanner", "-healthcheck"]

ENTRYPOINT ["/usr/local/bin/baoan-scanner"]

# 8. Hardened Distroless Production Server Image (published as devcreations/baoan)
# Contains ONLY /usr/local/bin/baoan-server + CA certs + tzdata (zero shell, zero git, zero package manager).
FROM gcr.io/distroless/static-debian12:nonroot AS production
LABEL org.opencontainers.image.title="Baoan" \
      org.opencontainers.image.description="Self-hosted open-source secret management, secret syncing, Agent Vault proxy, and secret scanning" \
      org.opencontainers.image.licenses="MIT"

COPY --from=rootfs-prep --chown=65532:65532 /rootfs/data /data
COPY --from=server-builder /out/baoan-server /usr/local/bin/baoan-server

WORKDIR /data

ENV BAOAN_PORT=8080 \
    BAOAN_AGENT_PROXY_PORT=8443 \
    BAOAN_DATA_DIR=/data

VOLUME ["/data"]
EXPOSE 8080 8443

USER 65532:65532

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/baoan-server", "-healthcheck"]

ENTRYPOINT ["/usr/local/bin/baoan-server"]
