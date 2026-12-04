# glassbox team server image (V1 B7). Multi-stage: build the web UI, build
# the binary with the UI embedded, then copy only the binary into a minimal,
# non-root runtime image (distroless: no shell, no package manager).
#
#   docker build -t glassbox-agent .
#   docker compose up        # see compose.yaml and docs/team-server.md

FROM node:24-bookworm-slim AS web
WORKDIR /src/web
RUN corepack enable
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/ ./
RUN pnpm build

FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY . .
COPY --from=web /src/web/dist web/dist
RUN cargo build --release --locked -p glassbox-agent \
    && cp target/release/glassbox /glassbox

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /glassbox /usr/local/bin/glassbox
USER nonroot
ENV GLASSBOX_LISTEN=0.0.0.0:8080 \
    GLASSBOX_DATA_DIR=/tmp/glassbox
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/glassbox"]
CMD ["server", "run"]
