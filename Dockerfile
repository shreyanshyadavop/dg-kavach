# DG Kavach auth backend — zero dependencies, so the image stays tiny.
FROM node:20-alpine

ENV NODE_ENV=production
WORKDIR /app

COPY backend/package.json ./package.json
COPY backend/server.js ./server.js

# Run as the unprivileged built-in node user; data lives on a volume.
RUN mkdir -p /app/data && chown -R node:node /app
USER node
VOLUME ["/app/data"]

ENV DATA_FILE=/app/data/users.json
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD wget -qO- "http://127.0.0.1:${PORT:-3000}/health" || exit 1

CMD ["node", "server.js"]
