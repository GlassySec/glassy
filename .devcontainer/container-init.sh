#!/usr/bin/env bash
# Container entrypoint (runs as root on every start, before anyone attaches).
#   1. apply the firewall; if that fails the container exits (fail closed)
#   2. make sure the named volumes are owned by the dev user
#   3. periodically re-resolve the allowlist (CDN IPs rotate)
#   4. hand off to CMD (sleep infinity)
# The dev user never gets root: there is no sudo in this image.

set -euo pipefail

DEV_USER=dev

/usr/local/bin/init-firewall.sh

for dir in \
    "/home/$DEV_USER/.cargo/registry" \
    "/home/$DEV_USER/.cargo/git" \
    "/home/$DEV_USER/.claude" \
    "/home/$DEV_USER/.shell-history" \
    /cache/cargo-target \
    /cache/pnpm-store \
    /workspaces/blackbox/web/node_modules; do
    if [ -d "$dir" ] && [ "$(stat -c %U "$dir")" != "$DEV_USER" ]; then
        chown "$DEV_USER:$DEV_USER" "$dir"
    fi
done

(
    while sleep 600; do
        /usr/local/bin/init-firewall.sh --refresh || echo "[firewall] refresh failed" >&2
    done
) &

exec "$@"
