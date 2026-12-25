# syntax=docker/dockerfile:1

# Stage 1: build the React/Tailwind frontend.
FROM node:26-alpine AS build
WORKDIR /src
COPY package.json package-lock.json* ./
RUN npm ci --no-audit --no-fund || npm install --no-audit --no-fund
COPY . .
RUN npm run build

# Stage 2: runtime. Only the server, CLI and built assets ship.
FROM node:26-alpine AS runtime
RUN apk add --no-cache tini
WORKDIR /app
ENV NODE_ENV=production \
    UI_HOST=0.0.0.0 \
    UI_PORT=8788 \
    UI_STATIC_DIR=/app/dist \
    UI_DATA_DIR=/data

COPY package.json package-lock.json* ./
# `@node-rs/argon2` is the only runtime dependency; it ships prebuilt binaries
# for linux-x64/arm64 (glibc and musl) as optionalDependencies.
RUN npm ci --omit=dev --no-audit --no-fund || npm install --omit=dev --no-audit --no-fund
COPY server ./server
COPY bin/pcloud-ui.js ./bin/pcloud-ui.js
COPY --from=build /src/dist ./dist

# The container runs as uid 100 / gid 101, matching the bridge image so a
# `chown -R 100:101 config ui-data` on the host works for both. Create the
# group/user by explicit id, then own the files by id (no dependence on how
# BusyBox picks names).
RUN addgroup -g 101 bridge && adduser -u 100 -G bridge -S bridge \
    && mkdir -p /data \
    && chown -R 100:101 /app /data
USER 100:101

EXPOSE 8788
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD node -e "fetch('http://127.0.0.1:'+(process.env.UI_PORT||8788)+'/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

ENTRYPOINT ["/sbin/tini", "--", "node", "bin/pcloud-ui.js"]
CMD ["serve"]
