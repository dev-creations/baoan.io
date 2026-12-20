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

# 3. Cross-compile CLI binary (independent of web UI & cmd/server; runs in parallel with web-builder)
FROM go-deps AS cli-builder
ARG TARGETOS=linux
ARG TARGETARCH
COPY cmd/cli/ ./cmd/cli/
COPY internal/ ./internal/
RUN --mount=type=cache,id=gomod,target=/go/pkg/mod \
    --mount=type=cache,id=gobuild-${TARGETOS}-${TARGETARCH},target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/baoan ./cmd/cli

# 4. Cross-compile isolated Radar scanner binary (zero DB / zero master-key dependencies; runs in parallel)
FROM go-deps AS scanner-builder
ARG TARGETOS=linux
ARG TARGETARCH
COPY cmd/scanner/ ./cmd/scanner/
COPY internal/ ./internal/
RUN --mount=type=cache,id=gomod,target=/go/pkg/mod \
    --mount=type=cache,id=gobuild-${TARGETOS}-${TARGETARCH},target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/baoan-scanner ./cmd/scanner

# 5. Cross-compile Server binary (embeds built web UI)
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

# 6. Optional devtarget builder (stdlib-only; skipped when building target=production)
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
FROM alpine:3.25 AS devtarget
RUN apk add --no-cache ca-certificates
COPY --from=devtarget-builder /out/baoan-devtarget /usr/local/bin/baoan-devtarget
EXPOSE 9090
ENTRYPOINT ["/usr/local/bin/baoan-devtarget"]

# Optional minimal isolated Radar scanner image (used by docker-compose.yml --profile sandbox)
FROM alpine:3.25 AS scanner
LABEL org.opencontainers.image.title="Baoan Radar Scanner" \
      org.opencontainers.image.description="Isolated, zero-secret Radar Git repository scanner sidecar/job image" \
      org.opencontainers.image.licenses="MIT"

RUN apk add --no-cache ca-certificates git tzdata wget && \
    addgroup -S baoan && adduser -S -G baoan -h /tmp baoan

COPY --from=scanner-builder /out/baoan-scanner /usr/local/bin/baoan-scanner

ENV BAOAN_SCANNER_ADDR=:8090
EXPOSE 8090

USER baoan

HEALTHCHECK --interval=15s --timeout=5s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8090/health || exit 1

ENTRYPOINT ["/usr/local/bin/baoan-scanner"]

# 7. Hardened Production Runtime Image (default target — includes baoan-server, baoan CLI, and baoan-scanner)
FROM alpine:3.25 AS production
LABEL org.opencontainers.image.title="Baoan" \
      org.opencontainers.image.description="Self-hosted open-source secret management, secret syncing, Agent Vault proxy, and secret scanning" \
      org.opencontainers.image.licenses="MIT"

RUN apk add --no-cache ca-certificates git tzdata wget && \
    addgroup -S baoan && adduser -S -G baoan -h /app baoan && \
    mkdir -p /data /data/synced && chown -R baoan:baoan /data /app

WORKDIR /app
COPY --from=cli-builder /out/baoan /usr/local/bin/baoan
COPY --from=scanner-builder /out/baoan-scanner /usr/local/bin/baoan-scanner
COPY --from=server-builder /out/baoan-server /usr/local/bin/baoan-server

ENV BAOAN_PORT=8080 \
    BAOAN_AGENT_PROXY_PORT=8443 \
    BAOAN_DATA_DIR=/data

VOLUME ["/data"]
EXPOSE 8080 8443

USER baoan

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:${BAOAN_PORT}/api/v1/health || exit 1

ENTRYPOINT ["/usr/local/bin/baoan-server"]
