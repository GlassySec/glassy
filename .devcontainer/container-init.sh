#!/usr/bin/env bash
# Container entrypoint (runs as root on every start, before anyone attaches).
#   1. apply the firewall; if that fails the container exits (fail closed).
#      HELMLOCK_FIREWALL=off (set by host-init.sh, default in Codespaces)
#      skips it and leaves a marker that post-create.sh reports.
#   2. make sure the named volumes are owned by the dev user
#   3. periodically re-resolve the allowlist (CDN IPs rotate)
#   4. hand off to CMD (sleep infinity)
# The dev user never gets root: there is no sudo in this image.

set -euo pipefail

DEV_USER=dev

# host-init.sh normally decides (on/off). "auto" (no .env) re-detects
# Codespaces here so a codespace never fails closed by accident.
fw="${HELMLOCK_FIREWALL:-auto}"
if [ "$fw" = "auto" ]; then
    if [ "${CODESPACES:-}" = "true" ]; then fw=off; else fw=on; fi
fi
if [ "$fw" = "off" ]; then
    echo "[firewall] DISABLED (HELMLOCK_FIREWALL=off): outbound network is unrestricted" >&2
    touch /run/helmlock-firewall-off
else
    rm -f /run/helmlock-firewall-off
    /usr/local/bin/init-firewall.sh
fi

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

[ -e /run/helmlock-firewall-off ] || (
    while sleep 600; do
        /usr/local/bin/init-firewall.sh --refresh || echo "[firewall] refresh failed" >&2
    done
) &

exec "$@"
