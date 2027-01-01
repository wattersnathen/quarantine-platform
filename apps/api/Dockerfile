# syntax=docker/dockerfile:1.7

# Multi-stage, non-root, shell-less production container for Quarantine Platform Go API
# and its companion migration runner (`quarantine-migrate`).
#
# Build from repository root:
#   docker build -f apps/api/Dockerfile -t quarantine-api:local .
#
# Run API (requires non-superuser app_user DATABASE_URL — Invariant #2):
#   docker run --rm -p 8080:8080 -e DATABASE_URL=... quarantine-api:local
#
# Run migrations as a separate one-shot job/initContainer (owner MIGRATION_DATABASE_URL):
#   docker run --rm --entrypoint /usr/local/bin/quarantine-migrate \
#     -e MIGRATION_DATABASE_URL=... quarantine-api:local up

FROM --platform=$BUILDPLATFORM golang:1.26.3-bookworm AS builder

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_DATE=unknown

WORKDIR /src

# Download Go modules first for optimal layer caching.
COPY go.mod go.sum ./
RUN go mod download

# Copy Go sources required for apps/api and shared pkg/.
COPY pkg ./pkg
COPY apps/api ./apps/api

ENV CGO_ENABLED=0 \
    GOOS=${TARGETOS} \
    GOARCH=${TARGETARCH}

RUN mkdir -p /out && \
    LDFLAGS="-s -w -X github.com/wattersnathen/quarantine-platform/apps/api/internal/buildinfo.Version=${VERSION} -X github.com/wattersnathen/quarantine-platform/apps/api/internal/buildinfo.Commit=${COMMIT} -X github.com/wattersnathen/quarantine-platform/apps/api/internal/buildinfo.BuildDate=${BUILD_DATE}" && \
    go build -trimpath -ldflags="${LDFLAGS}" -o /out/quarantine-api ./apps/api/cmd/server && \
    go build -trimpath -ldflags="${LDFLAGS}" -o /out/quarantine-migrate ./apps/api/cmd/migrate

# Distroless static runtime: non-root (UID/GID 65532), CA certificates + tzdata, zero shell/pkg manager.
FROM gcr.io/distroless/static-debian12:nonroot AS runtime

ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_DATE=unknown

LABEL org.opencontainers.image.title="quarantine-api" \
      org.opencontainers.image.description="Quarantine Platform multi-tenant Go API, River worker, MCP server, and migration runner" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}" \
      org.opencontainers.image.created="${BUILD_DATE}"

COPY --from=builder --chmod=0555 /out/quarantine-api /usr/local/bin/quarantine-api
COPY --from=builder --chmod=0555 /out/quarantine-migrate /usr/local/bin/quarantine-migrate

ENV PORT=8080
EXPOSE 8080

USER nonroot:nonroot

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/quarantine-api", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/quarantine-api"]
