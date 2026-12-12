#!/bin/bash
# Sample managed install of helmlock for macOS, as a Jamf Pro policy script or
# a Kandji custom script (both run as root). Deploy the helmlock binary first,
# for example in a package that places it at SOURCE_BINARY. Edit the values
# below. See docs/managed-install.md.
set -euo pipefail

SOURCE_BINARY="/Library/Application Support/helmlock-deploy/helmlock"
SERVER="https://helmlock.example.com"
ORG="acme"
POLICY_KEY="<64 hex digits>"
POLICY_FILE=""

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
args=(install --managed --server "$SERVER" --org "$ORG" --policy-key "$POLICY_KEY" --no-pause --lock)
[ -n "$POLICY_FILE" ] && args+=(--policy-file "$POLICY_FILE")
"$SOURCE_BINARY" "${args[@]}"
# Exit non-zero (so Jamf or Kandji reports it) if anything is missing or
# writable by users.
/usr/local/bin/helmlock doctor --managed
