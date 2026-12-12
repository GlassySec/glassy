#!/usr/bin/env bash
# Runs once inside the container after it is created (as the dev user).
# Verifies the toolchain and prints next steps. Does not install anything.

set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

fail=0
check() {
    local label="$1"; shift
    local out
    if out=$("$@" 2>&1); then
        printf '  ok   %-8s %s\n' "$label" "$(echo "$out" | head -1)"
    else
        printf '  FAIL %-8s %s\n' "$label" "$(echo "$out" | head -1)"
        fail=1
    fi
}

echo "helmlock dev container: checking toolchain"
check cargo  cargo --version
check rustc  rustc --version
check node   node --version
check pnpm   bash -c 'cd web && pnpm --version'
check claude claude --version

if [ "${HELMLOCK_IN_CONTAINER:-}" != "1" ]; then
    echo "  FAIL HELMLOCK_IN_CONTAINER is not set to 1"
    fail=1
fi

store=$(cd web && pnpm store path 2>/dev/null || true)
case "$store" in
    /cache/pnpm-store*) ;;
    *) echo "  WARN pnpm store is '$store', expected /cache/pnpm-store (see docs/dev-environment.md)" ;;
esac

if [ -e /run/helmlock-firewall-off ]; then
    echo "  WARN firewall is OFF (HELMLOCK_FIREWALL=off): outbound network is unrestricted."
else
    echo "  ok   firewall active (default-deny outbound)"
fi

if [ -e /host-claude/projects/.helmlock-placeholder ]; then
    echo "  info /host-claude/projects is an empty placeholder (host transcripts are opt-in;"
    echo "       see \"Host transcripts\" in docs/dev-environment.md)."
elif touch /host-claude/projects/.write-test 2>/dev/null; then
    rm -f /host-claude/projects/.write-test
    echo "  FAIL /host-claude/projects is WRITABLE; it must be mounted read-only"
    fail=1
else
    echo "  ok   host transcripts mounted read-only at /host-claude/projects"
fi

if [ "$fail" -ne 0 ]; then
    echo "helmlock dev container: NOT ready (see failures above)"
    exit 1
fi

cat <<'EOF'
helmlock dev container: ready.
Next steps:
  cd web && pnpm install        # first time only: creates web/pnpm-lock.yaml
  cargo test --workspace        # Rust checks
  pnpm -C web lint && pnpm -C web typecheck && pnpm -C web test
EOF
