# Sentinel gateway image. Multi-arch friendly: no native modules.
FROM node:25-alpine@sha256:bdf2cca6fe3dabd014ea60163eca3f0f7015fbd5c7ee1b0e9ccb4ced6eb02ef4 AS build
WORKDIR /app
COPY package.json package-lock.json tsconfig.base.json ./
COPY packages ./packages
COPY scripts ./scripts
RUN npm ci --ignore-scripts --no-audit --no-fund && npm run build && npm prune --omit=dev --ignore-scripts --no-audit --no-fund

FROM node:25-alpine@sha256:bdf2cca6fe3dabd014ea60163eca3f0f7015fbd5c7ee1b0e9ccb4ced6eb02ef4
ENV SENTINEL_CONTAINER=1 NODE_ENV=production \
    SENTINEL_CONFIG=/data/sentinel.yaml
WORKDIR /app
COPY --from=build /app /app
COPY LICENSE NOTICE THIRD_PARTY_NOTICES.md ./
RUN printf '#!/bin/sh\nexec node /app/packages/core/dist/src/bin.js "$@"\n' > /usr/local/bin/sentinel \
 && chmod 0755 /usr/local/bin/sentinel \
 && mkdir -p /data && chown node:node /data
USER node
VOLUME /data
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD wget -qO- http://127.0.0.1:8787/v1/health >/dev/null || exit 1
ENTRYPOINT ["sentinel"]
CMD ["start", "--host", "0.0.0.0"]
