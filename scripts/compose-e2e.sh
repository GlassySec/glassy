#!/usr/bin/env bash
# End-to-end test of the team server image (V1 B7), run in CI:
# `docker compose up`, create an org with an admin and two members, connect
# two "laptops" with `glassbox login` (approving through the same endpoints
# the /device page uses), sync synthetic sessions from both, and check what
# each user can see. All data is synthetic; all secrets are random.
set -euo pipefail
cd "$(dirname "$0")/.."

URL=http://127.0.0.1:8080
POSTGRES_PASSWORD="$(openssl rand -hex 16)"
GLASSBOX_MASTER_KEY="$(openssl rand -hex 32)"
GLASSBOX_PUBLIC_URL="$URL"
export POSTGRES_PASSWORD GLASSBOX_MASTER_KEY GLASSBOX_PUBLIC_URL
PW="a long enough password"
WORK="$(mktemp -d)"
FIX="$PWD/crates/ingest/tests/fixtures"

cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then docker compose logs --no-color | tail -50 || true; fi
  docker compose down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$WORK"
  exit "$status"
}
trap cleanup EXIT

docker compose up -d --build --wait
for _ in $(seq 1 60); do
  curl -fsS "$URL/api/v1/meta" >/dev/null 2>&1 && break
  sleep 1
done

gb() { docker compose exec -T glassbox glassbox "$@"; }
gb server add-org acme --name "Acme"
for u in admin alice bob; do
  echo "$PW" | gb server add-user --email "$u@example.test" --name "$u" >/dev/null
done
gb server add-member --org acme --email admin@example.test --role admin
gb server add-member --org acme --email alice@example.test --role member
gb server add-member --org acme --email bob@example.test --role member

# The laptops use the very binary from the image.
docker cp "$(docker compose ps -q glassbox)":/usr/local/bin/glassbox "$WORK/glassbox"

signin() { # $1 = user, $2 = cookie jar
  curl -fsS -c "$2" -H "Origin: $URL" -H 'Content-Type: application/json' \
    -d "{\"email\":\"$1@example.test\",\"password\":\"$PW\"}" "$URL/api/v1/login" >/dev/null
}

laptop() { # $1 = user; remaining args: environment for the import
  local user="$1"; shift
  local home="$WORK/$user"
  mkdir -p "$home"
  local none="$home/none"
  local env=(GLASSBOX_DATA_DIR="$home/data" GLASSBOX_LOG=error
    GLASSBOX_CLAUDE_DIR="$none/claude" CODEX_HOME="$none/codex" GEMINI_CLI_HOME="$none/gemini"
    CURSOR_CONFIG_DIR="$none/cursor" GLASSBOX_CURSOR_USER_DIR="$none/cursor-user" "$@")
  env "${env[@]}" "$WORK/glassbox" login "$URL" --name "$user laptop" >"$home/login.out" 2>&1 &
  local pid=$!
  local code=""
  for _ in $(seq 1 30); do
    code="$(sed -n 's/.*confirm the code \([A-Z]\{4\}-[A-Z]\{4\}\).*/\1/p' "$home/login.out")"
    [ -n "$code" ] && break
    sleep 1
  done
  [ -n "$code" ] || { cat "$home/login.out"; return 1; }
  signin "$user" "$home/jar"
  curl -fsS -b "$home/jar" -H "Origin: $URL" -H 'Content-Type: application/json' \
    -d "{\"user_code\":\"$code\",\"approve\":true}" "$URL/api/v1/device/approve"
  wait "$pid"
  if [ "$user" = alice ]; then
    env "${env[@]}" "$WORK/glassbox" import --path "$FIX/projects" >/dev/null
  else
    env "${env[@]}" "$WORK/glassbox" import >/dev/null
  fi
  local start end
  start=$(date +%s)
  env "${env[@]}" "$WORK/glassbox" sync
  end=$(date +%s)
  echo "$user synced in $((end - start)) s"
}

laptop alice
laptop bob CODEX_HOME="$FIX/codex"

count() { # $1 = user, $2 = jq filter on the sessions list
  signin "$1" "$WORK/$1.jar"
  curl -fsS -b "$WORK/$1.jar" "$URL/api/v1/sessions" | jq -r "$2"
}
all=$(count admin '.sessions | length')
alice=$(count alice '.sessions | length')
bob=$(count bob '.sessions | length')
agents=$(count admin '[.sessions[].agent] | unique | join(",")')
echo "admin sees $all sessions ($agents); alice $alice; bob $bob"
[ "$all" -gt 0 ] && [ "$alice" -gt 0 ] && [ "$bob" -gt 0 ]
[ "$all" -eq $((alice + bob)) ] || { echo "members must see only their own sessions"; exit 1; }
[ "$(count alice '[.sessions[].agent] | unique | join(",")')" = "claude-code" ]
case "$agents" in *claude-code*codex* | *codex*claude-code*) ;; *) echo "admin should see both laptops"; exit 1 ;; esac

ok=$(curl -fsS -b "$WORK/admin.jar" "$URL/api/v1/verify" | jq -r .ok)
[ "$ok" = true ] || { echo "device chains should verify"; exit 1; }
gb server access-log --org acme | grep -q "/api/v1/sessions"
echo "compose e2e: ok"
