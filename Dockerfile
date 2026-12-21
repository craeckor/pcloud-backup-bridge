# syntax=docker/dockerfile:1

# Works on any architecture Node supports (amd64, arm64, armv7).
FROM node:26-alpine

RUN apk add --no-cache tini

WORKDIR /app

# No runtime dependencies, so only the sources need to be copied.
COPY package.json ./
COPY src ./src
COPY bin ./bin

ENV NODE_ENV=production \
    BRIDGE_HOST=0.0.0.0 \
    BRIDGE_PORT=8787

# Run as an unprivileged user.
RUN addgroup -S bridge && adduser -S -G bridge bridge \
    && chown -R bridge:bridge /app
USER bridge

EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD node -e "fetch('http://127.0.0.1:'+(process.env.BRIDGE_PORT||8787)+'/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

ENTRYPOINT ["/sbin/tini", "--", "node", "bin/pcloud-backup.js"]
CMD ["serve"]
