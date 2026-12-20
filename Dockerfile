# syntax=docker/dockerfile:1

# 1. Build React/Vite Dashboard UI (runs natively on host BUILDPLATFORM)
FROM --platform=$BUILDPLATFORM node:22-alpine AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json* ./
RUN npm ci || npm install
COPY web/ ./
RUN npm run build

# 2. Cross-compile Go Binaries natively on BUILDPLATFORM for TARGETOS/TARGETARCH
FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS go-builder
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY --from=web-builder /src/internal/webui/dist ./internal/webui/dist
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/baoan-server ./cmd/server && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/baoan ./cmd/cli && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/baoan-devtarget ./cmd/devtarget

# Optional stage used only by docker-compose.yml (--profile dev) for local testing
FROM alpine:3.21 AS devtarget
RUN apk add --no-cache ca-certificates
COPY --from=go-builder /out/baoan-devtarget /usr/local/bin/baoan-devtarget
EXPOSE 9090
ENTRYPOINT ["/usr/local/bin/baoan-devtarget"]

# 3. Hardened Production Runtime Image (default target)
FROM alpine:3.21 AS production
LABEL org.opencontainers.image.title="Baoan" \
      org.opencontainers.image.description="Self-hosted open-source secret management, secret syncing, Agent Vault proxy, and secret scanning" \
      org.opencontainers.image.licenses="MIT"

RUN apk add --no-cache ca-certificates git tzdata wget && \
    addgroup -S baoan && adduser -S -G baoan -h /app baoan && \
    mkdir -p /data /data/synced && chown -R baoan:baoan /data /app

WORKDIR /app
COPY --from=go-builder /out/baoan-server /usr/local/bin/baoan-server
COPY --from=go-builder /out/baoan /usr/local/bin/baoan

ENV BAOAN_PORT=8080 \
    BAOAN_AGENT_PROXY_PORT=8443 \
    BAOAN_DATA_DIR=/data

VOLUME ["/data"]
EXPOSE 8080 8443

USER baoan

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:${BAOAN_PORT}/api/v1/health || exit 1

ENTRYPOINT ["/usr/local/bin/baoan-server"]
