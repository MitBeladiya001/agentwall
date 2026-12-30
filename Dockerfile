# syntax=docker/dockerfile:1

FROM node:22-slim AS build
WORKDIR /app

# Toolchain needed for native better-sqlite3 build when no prebuilt binary matches.
RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ && rm -rf /var/lib/apt/lists/*

COPY package.json package-lock.json ./
COPY packages/agentwall/package.json packages/agentwall/package.json
RUN npm ci

COPY packages/agentwall/tsconfig.json packages/agentwall/tsconfig.json
COPY packages/agentwall/src packages/agentwall/src
RUN npm run build && npm prune --omit=dev

FROM node:22-slim AS runtime
WORKDIR /app

ENV NODE_ENV=production
ENV AGENTWALL_DB=/data/audit.db

RUN groupadd --system --gid 1001 agentwall \
  && useradd --system --uid 1001 --gid agentwall --home /data agentwall \
  && mkdir -p /data && chown agentwall:agentwall /data

COPY --from=build /app/package.json ./package.json
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/packages/agentwall/package.json ./packages/agentwall/package.json
COPY --from=build /app/packages/agentwall/dist ./packages/agentwall/dist

VOLUME ["/data"]
EXPOSE 8787
USER agentwall

ENTRYPOINT ["node", "/app/packages/agentwall/dist/cli/index.js"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8787"]
