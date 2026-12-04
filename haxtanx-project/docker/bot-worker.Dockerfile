# syntax=docker/dockerfile:1

FROM node:22-alpine AS base
ENV PNPM_HOME="/pnpm"
ENV PATH="$PNPM_HOME:$PATH"
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0
RUN corepack enable

FROM base AS build
WORKDIR /app
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml tsconfig.base.json ./
COPY packages/shared/package.json ./packages/shared/
COPY packages/config/package.json ./packages/config/
COPY packages/logger/package.json ./packages/logger/
COPY packages/database/package.json ./packages/database/
COPY packages/queue/package.json ./packages/queue/
COPY apps/backend/bot-worker/package.json ./apps/backend/bot-worker/
RUN pnpm install --frozen-lockfile --filter @haxtanx/bot-worker...

COPY packages ./packages
COPY apps/backend/bot-worker ./apps/backend/bot-worker
RUN pnpm --filter @haxtanx/bot-worker... build
RUN pnpm --filter @haxtanx/bot-worker deploy --prod /prod/bot-worker

FROM node:22-alpine AS runtime
WORKDIR /app
ENV NODE_ENV=production
COPY --from=build --chown=node:node /prod/bot-worker ./
USER node
CMD ["node", "dist/index.js"]
