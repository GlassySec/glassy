# helmlock team server image (V1 B7). Multi-stage: build the web UI, build
# the binary with the UI embedded, then copy only the binary into a minimal,
# non-root runtime image (distroless: no shell, no package manager).
#
#   docker build -t helmlock .
#   docker compose up        # see compose.yaml and docs/team-server.md

FROM node:25-trixie-slim AS web
WORKDIR /src/web
RUN corepack enable
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/ ./
RUN pnpm build

FROM rust:1-slim-trixie AS build
WORKDIR /src
COPY . .
COPY --from=web /src/web/dist web/dist
RUN cargo build --release --locked -p helmlock \
    && cp target/release/helmlock /helmlock

FROM gcr.io/distroless/cc-debian13:nonroot
# Published (by the maintainers) as ghcr.io/helmlock/helmlock.
LABEL org.opencontainers.image.title="helmlock" \
      org.opencontainers.image.source="https://github.com/helmlock/helmlock" \
      org.opencontainers.image.url="https://helmlock.dev" \
      org.opencontainers.image.documentation="https://helmlock.dev/docs" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /helmlock /usr/local/bin/helmlock
USER nonroot
ENV HELMLOCK_LISTEN=0.0.0.0:8080 \
    HELMLOCK_DATA_DIR=/tmp/helmlock
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/helmlock"]
CMD ["server", "run"]
