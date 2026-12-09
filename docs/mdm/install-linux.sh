#!/usr/bin/env bash
# Sample managed install of glassbox for Linux fleets (run as root from your
# configuration management or a shell loop). Edit the values below. See
# docs/managed-install.md.
set -euo pipefail

# Where your fleet tooling puts the glassbox binary before this runs.
SOURCE_BINARY="/opt/fleet/glassbox"
SERVER="https://glassbox.example.com"
ORG="acme"
# `glassbox server policy key --org acme` on the team server (first line).
POLICY_KEY="<64 hex digits>"
# Optional: a signed policy copy (GET /api/v1/policy, saved as JSON), so the
# floor holds before the first sync. Leave empty to skip.
POLICY_FILE=""

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
args=(install --managed --server "$SERVER" --org "$ORG" --policy-key "$POLICY_KEY" --no-pause --lock)
[ -n "$POLICY_FILE" ] && args+=(--policy-file "$POLICY_FILE")
# The binary copies itself to /usr/local/bin/glassbox and writes the hooks.
"$SOURCE_BINARY" "${args[@]}"
/usr/local/bin/glassbox doctor --managed
