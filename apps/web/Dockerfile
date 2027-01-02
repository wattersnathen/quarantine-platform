# syntax=docker/dockerfile:1.7

# Multi-stage, non-root production container for Quarantine Platform Next.js Web UI
# using Next.js `output: 'standalone'`.
#
# Build from apps/web context:
#   docker build -f apps/web/Dockerfile -t quarantine-web:local apps/web
#
# Note: Only public NEXT_PUBLIC_* values are accepted as build args; runtime secrets
# (CLERK_SECRET_KEY, QUARANTINE_API_URL) MUST be supplied at container runtime.

FROM node:22.24.0-alpine AS base
ENV PNPM_HOME="/pnpm"
ENV PATH="$PNPM_HOME:$PATH"
ENV NEXT_TELEMETRY_DISABLED=1
RUN corepack enable && corepack prepare pnpm@10.33.0 --activate

FROM base AS deps
WORKDIR /app
COPY package.json pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile

FROM base AS builder
WORKDIR /app

ARG NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY=""
ARG NEXT_PUBLIC_QUARANTINE_API_URL=""
ARG NEXT_PUBLIC_CLERK_SIGN_IN_URL="/sign-in"
ARG NEXT_PUBLIC_CLERK_SIGN_UP_URL="/sign-up"

ENV NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY=${NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY} \
    NEXT_PUBLIC_QUARANTINE_API_URL=${NEXT_PUBLIC_QUARANTINE_API_URL} \
    NEXT_PUBLIC_CLERK_SIGN_IN_URL=${NEXT_PUBLIC_CLERK_SIGN_IN_URL} \
    NEXT_PUBLIC_CLERK_SIGN_UP_URL=${NEXT_PUBLIC_CLERK_SIGN_UP_URL}

COPY --from=deps /app/node_modules ./node_modules
COPY . .

RUN mkdir -p public && pnpm build

FROM node:22.24.0-alpine AS runtime

ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_DATE=unknown

LABEL org.opencontainers.image.title="quarantine-web" \
      org.opencontainers.image.description="Quarantine Platform Next.js Control Plane & Triage Workbench" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}" \
      org.opencontainers.image.created="${BUILD_DATE}"

WORKDIR /app

ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    HOSTNAME="0.0.0.0" \
    PORT=3000

RUN addgroup --system --gid 1001 nodejs && \
    adduser --system --uid 1001 --ingroup nodejs nextjs

# Copy immutable application artifacts owned by root:root (read-only for runtime user nextjs),
# and create a writable Next.js cache directory owned by nextjs:nodejs.
COPY --from=builder /app/public ./public
COPY --from=builder /app/.next/standalone ./
COPY --from=builder /app/.next/static ./.next/static
RUN mkdir -p /app/.next/cache && chown nextjs:nodejs /app/.next/cache

USER nextjs:nodejs

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=3s --start-period=15s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:' + (process.env.PORT || 3000) + '/api/healthz', { redirect: 'manual', signal: AbortSignal.timeout(2500) }).then(r => process.exit(r.status === 200 ? 0 : 1)).catch(() => process.exit(1))"]

CMD ["node", "server.js"]
