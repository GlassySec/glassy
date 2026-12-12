# syntax=docker/dockerfile:1
#
# helmlock development container.
# Adapted from Anthropic's reference Claude Code dev container
# (github.com/anthropics/claude-code/.devcontainer), with these changes:
#   - pinned Debian base (by digest) and pinned, checksum-verified toolchains
#   - Rust (rustup) + Node 24 LTS + pnpm via corepack
#   - the non-root user `dev` has NO sudo at all; the firewall is applied by
#     the root entrypoint (container-init.sh) before anyone attaches
#   - stricter firewall (see init-firewall.sh)
#
# See docs/dev-environment.md. Bump versions here, then "Rebuild Container".

FROM debian:trixie-slim@sha256:ab3b3c8c5159eebfca4376430132d53c4d425f869c765ecbe47177a030da575d

ARG RUST_VERSION=1.100.1
ARG RUSTUP_VERSION=1.29.3
ARG RUSTUP_SHA256_AMD64=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55
ARG RUSTUP_SHA256_ARM64=9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282
ARG NODE_VERSION=24.22.3
ARG NODE_SHA256_AMD64=4f2b175a6d53a5c617a80dba2676238a0688cef28c6da4eba35c7d844e66fcfb
ARG NODE_SHA256_ARM64=6e51a2ada00f0011cc266f65d98922b403d7ad88f809ca2aa615a5fe1ce6e86c
ARG PNPM_VERSION=12.23.0
ARG GH_VERSION=2.106.0
ARG GH_SHA256_AMD64=a476449fa9625413c54a3734eded62e9e480e49f421ff08e7f3b3879c059a033
ARG GH_SHA256_ARM64=5e8a0c51e1a8345f36bd0b8bb88604b6a5388df16f3ab3e3b9b6d794fa223a67
ARG CLAUDE_CODE_VERSION=2.1.332
ARG USERNAME=dev
ARG USER_UID=1000
ARG USER_GID=1000

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8

# Base tooling + firewall tools. No sudo package is installed.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential pkg-config git ca-certificates curl xz-utils \
      iptables ipset iproute2 dnsutils aggregate jq procps less \
      postgresql \
 && rm -rf /var/lib/apt/lists/*

# Node.js (official tarball, sha256-verified).
RUN set -eux; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
      amd64) node_arch=x64;   node_sha="$NODE_SHA256_AMD64" ;; \
      arm64) node_arch=arm64; node_sha="$NODE_SHA256_ARM64" ;; \
      *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
    esac; \
    curl -fsSLo /tmp/node.tar.xz "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${node_arch}.tar.xz"; \
    echo "${node_sha}  /tmp/node.tar.xz" | sha256sum -c -; \
    tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1 --no-same-owner; \
    rm /tmp/node.tar.xz; \
    node --version; \
    corepack enable pnpm

# GitHub CLI (official release tarball, sha256-verified): lets an agent read
# CI results and manage PRs once the user runs `gh auth login` with a token
# scoped to this repo. The token lives only in the container (not a volume),
# so a rebuild logs it out.
RUN set -eux; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
      amd64) gh_sha="$GH_SHA256_AMD64" ;; \
      arm64) gh_sha="$GH_SHA256_ARM64" ;; \
      *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
    esac; \
    curl -fsSLo /tmp/gh.tar.gz "https://github.com/cli/cli/releases/download/v${GH_VERSION}/gh_${GH_VERSION}_linux_${arch}.tar.gz"; \
    echo "${gh_sha}  /tmp/gh.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/gh.tar.gz -C /tmp; \
    install -m 0755 "/tmp/gh_${GH_VERSION}_linux_${arch}/bin/gh" /usr/local/bin/gh; \
    rm -rf /tmp/gh.tar.gz "/tmp/gh_${GH_VERSION}_linux_${arch}"; \
    gh --version

# Non-root user, and mount points for the named volumes (owned by the user so
# fresh volumes inherit the right ownership; container-init.sh re-checks).
RUN groupadd --gid "$USER_GID" "$USERNAME" \
 && useradd --uid "$USER_UID" --gid "$USER_GID" --create-home --shell /bin/bash "$USERNAME" \
 && mkdir -p \
      "/home/$USERNAME/.cargo/registry" "/home/$USERNAME/.cargo/git" \
      "/home/$USERNAME/.claude" "/home/$USERNAME/.shell-history" "/home/$USERNAME/.local/bin" \
      /cache/cargo-target /cache/pnpm-store \
 && chown -R "$USERNAME:$USERNAME" "/home/$USERNAME" /cache

USER $USERNAME
ENV CARGO_HOME=/home/$USERNAME/.cargo \
    RUSTUP_HOME=/home/$USERNAME/.rustup \
    COREPACK_ENABLE_DOWNLOAD_PROMPT=0 \
    PATH=/home/$USERNAME/.cargo/bin:/home/$USERNAME/.local/bin:$PATH

# Rust via rustup (rustup-init sha256-verified, toolchain pinned).
RUN set -eux; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
      amd64) triple=x86_64-unknown-linux-gnu;  rsha="$RUSTUP_SHA256_AMD64" ;; \
      arm64) triple=aarch64-unknown-linux-gnu; rsha="$RUSTUP_SHA256_ARM64" ;; \
      *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
    esac; \
    curl -fsSLo /tmp/rustup-init "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/${triple}/rustup-init"; \
    echo "${rsha}  /tmp/rustup-init" | sha256sum -c -; \
    chmod +x /tmp/rustup-init; \
    /tmp/rustup-init -y --no-modify-path --profile minimal \
      --default-toolchain "$RUST_VERSION" -c clippy -c rustfmt; \
    rm /tmp/rustup-init; \
    rustc --version; cargo --version

# pnpm (cached by corepack so it works behind the firewall) and Claude Code.
RUN set -eux; \
    corepack prepare "pnpm@${PNPM_VERSION}" --activate; \
    pnpm --version; \
    npm config set prefix "/home/$USERNAME/.local"; \
    npm install -g "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}"; \
    claude --version

# Persist shell history in its volume.
RUN printf '%s\n' \
      'export HISTFILE="$HOME/.shell-history/.bash_history"' \
      'export PROMPT_COMMAND="history -a${PROMPT_COMMAND:+; $PROMPT_COMMAND}"' \
      >> "/home/$USERNAME/.bashrc"

# Root-owned firewall and init scripts. The allowlist is baked into the image,
# so widening it requires a rebuild (an agent can't do it by editing a file).
USER root
COPY --chmod=0755 init-firewall.sh container-init.sh /usr/local/bin/
COPY --chmod=0644 allowlist.txt /etc/helmlock-firewall/allowlist.txt

# The container starts as root only to apply the firewall and fix volume
# ownership; VS Code and terminals attach as `dev` (remoteUser).
ENTRYPOINT ["/usr/local/bin/container-init.sh"]
CMD ["sleep", "infinity"]
