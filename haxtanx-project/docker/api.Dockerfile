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
COPY apps/backend/admin/package.json ./apps/backend/admin/
COPY apps/backend/api/package.json ./apps/backend/api/
RUN pnpm install --frozen-lockfile --filter @haxtanx/api...

COPY packages ./packages
COPY apps/backend/admin ./apps/backend/admin
COPY apps/backend/api ./apps/backend/api
RUN pnpm --filter @haxtanx/api... build
RUN pnpm --filter @haxtanx/api deploy --prod /prod/api

FROM node:22-alpine AS runtime
WORKDIR /app
ENV NODE_ENV=production
COPY --from=build --chown=node:node /prod/api ./
USER node
EXPOSE 4000
CMD ["node", "dist/index.js"]
