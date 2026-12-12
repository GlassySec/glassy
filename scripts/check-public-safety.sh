#!/usr/bin/env bash
# Public-repo safety check. See docs/PUBLIC_REPO_SAFETY.md.
#
#   scripts/check-public-safety.sh            check what is staged for commit
#   scripts/check-public-safety.sh --history  check every commit, message and
#                                             blob reachable from any ref (before a push)
#   scripts/check-public-safety.sh --range BASE..HEAD
#                                             check what a push or pull request adds:
#                                             added lines, new file names and commit
#                                             messages in that range (used by CI for
#                                             everyone; commit identities aren't
#                                             checked)
#
# Exits non-zero and lists findings if anything looks like a secret, personal
# data, or real (non-synthetic) agent data. Personal identifiers are never
# written in this public file: they are read from `.git/info/safety-patterns`
# (one extended regex per line, '#' comments), which lives inside .git and is
# therefore never committed or pushed.
#
# Uses only bash, git, grep and sed, so it runs on the host or in the container.

set -uo pipefail

mode="staged"
range=""
case "${1:-}" in
    --history) mode="history" ;;
    --range)
        mode="range"
        range="${2:-}"
        [ -n "$range" ] || { echo "usage: $0 --range BASE..HEAD" >&2; exit 2; }
        ;;
esac

root="$(git rev-parse --show-toplevel)" || exit 2
cd "$root" || exit 2
personal_file="$(git rev-parse --git-path info/safety-patterns)"

# NOTE: report() must run in the main shell, never in a pipeline (a subshell
# would lose the count). Feed scan_text with `< <(...)`.
findings=0
report() {
    findings=$((findings + 1))
    printf '  - %s\n' "$*" >&2
}

# Printed, but not a finding: nothing is blocked.
warn() {
    printf '  ! %s\n' "$*" >&2
}

# --- Content patterns (extended regex, case-insensitive) --------------------
# Written so that none of them matches its own source text.
secret_patterns=(
    'AKIA[0-9A-Z]{16}'                                   # AWS access key id
    '-----BEGIN [A-Z ]*PRIVATE KEY-----'                 # PEM private keys
    'gh[pousr]_[A-Za-z0-9]{30,}'                         # GitHub tokens
    'github_pat_[A-Za-z0-9_]{30,}'
    'sk-ant-[A-Za-z0-9_-]{20,}'                          # Anthropic API keys
    'sk-[A-Za-z0-9]{32,}'                                # OpenAI-style keys
    'xox[abpr]-[A-Za-z0-9-]{10,}'                        # Slack tokens
    'AIza[0-9A-Za-z_-]{35}'                              # Google API keys
    '(password|passwd|secret|token|api[_-]?key)["'\'' ]*[:=]["'\'' ]*[A-Za-z0-9/+_-]{12,}'
    'https?://[^/ :@]+:[^/ @]+@'                         # credentials in URLs
)
pii_patterns=(
    '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'     # email addresses (allowlist below)
    '/Users/[A-Za-z][^/ <>"'\''`]*'                      # macOS home paths
    '/home/[A-Za-z][^/ <>"'\''`]*'                       # Linux home paths
    '[A-Za-z]:\\\\+Users\\\\+[A-Za-z]'                   # Windows home paths (escaped)
    '[A-Za-z]:\\Users\\[A-Za-z]'                         # Windows home paths
    '/mnt/[a-z]/Users/[A-Za-z]'                          # WSL view of Windows homes
    '[A-Z]--Users-[A-Za-z]'                              # Claude Code encoded project dirs
    '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'  # UUIDs (real session ids)
)
# Matches that are fine: placeholders, synthetic domains, the container user,
# the noreply identities, and GitHub's own placeholder addresses.
# Also the cargo-dist release bot (admin+bot@axo.dev) and the standard
# Homebrew prefix (/home/linuxbrew), both in the generated release.yml, and
# GitHub's bot addresses (support@ and noreply@github.com) in Dependabot's
# sign-off and as the committer of commits GitHub makes.
# The project's own public contacts (SECURITY.md, the issue templates):
# security@ and support@helmlock.dev, exactly.
# The Sigma content pack's rule ids share one fixed synthetic prefix
# (a11a5e00-0000-4000-8000-...), which a random session id never has.
allow='(<you>|/home/dev\b|/home/\$|/Users/<|noreply@anthropic\.com|users\.noreply\.github\.com|@example\.(com|org)|@[a-z0-9.-]+\.(test|invalid|example)\b|@types/|@tanstack/|@eslint/|@vitejs/|@testing-library/|@tailwindcss/|@anthropic-ai/|git@github\.com|admin\+bot@axo\.dev|(support|noreply)@github\.com|(security|support)@helmlock\.dev|/home/linuxbrew\b|a11a5e00-0000-4000-8000-[0-9a-f]{12})'

personal_patterns=()
if [ -f "$personal_file" ]; then
    while IFS= read -r line; do
        line="${line%%#*}"
        line="$(printf '%s' "$line" | sed 's/[[:space:]]*$//')"
        [ -n "$line" ] && personal_patterns+=("$line")
    done < "$personal_file"
else
    echo "note: $personal_file not found; personal-identifier patterns are not checked." >&2
fi

# Files that may legitimately contain hashes or synthetic data shaped like the above.
skip_content='^(web/pnpm-lock\.yaml|Cargo\.lock)$'

scan_text() { # $1 = label, stdin = text
    local label="$1" text hits p
    text="$(cat)"
    [ -z "$text" ] && return
    for p in "${secret_patterns[@]}"; do
        hits="$(printf '%s\n' "$text" | grep -niE -e "$p" | head -3)"
        [ -n "$hits" ] && report "$label: possible secret: $(printf '%s' "$hits" | cut -c1-160 | tr '\n' ' ')"
    done
    for p in "${pii_patterns[@]}"; do
        hits="$(printf '%s\n' "$text" | grep -noiE -e "$p" | grep -viE "$allow" | head -3)"
        [ -n "$hits" ] && report "$label: possible personal data: $(printf '%s' "$hits" | tr '\n' ' ')"
    done
    # ${arr[@]+...}: bash 3.2 (macOS) treats an empty array as unset under set -u.
    for p in ${personal_patterns[@]+"${personal_patterns[@]}"}; do
        if printf '%s\n' "$text" | grep -qiE -e "$p"; then
            report "$label: matches a personal-identifier pattern from .git/info/safety-patterns"
        fi
    done
}

forbidden_path='(^|/)(\.env(\.[^/]*)?|local\.env|[^/]*\.(db|db-wal|db-shm|sqlite|key|pem|p12|pfx)|id_(rsa|dsa|ecdsa|ed25519)(\.pub)?|credentials(\.json)?|\.credentials\.json|settings\.local\.json)$'
allowed_path='(^|/)(\.env\.example|local\.env\.example)$'
check_path() { # $1 = path
    local p="$1"
    if printf '%s' "$p" | grep -qE "$forbidden_path" && ! printf '%s' "$p" | grep -qE "$allowed_path"; then
        report "forbidden file type: $p"
    fi
    case "$p" in
        host-claude/* | */host-claude/* | real-transcripts/*) report "real agent data path: $p" ;;
    esac
    if printf '%s' "$p" | grep -qE '\.jsonl$' && ! printf '%s' "$p" | grep -qE '^crates/ingest/tests/fixtures/'; then
        report "transcript-like .jsonl outside the synthetic fixtures: $p"
    fi
}

# Only for commits made in this clone (staged mode), and only a warning: a
# real email or a local timezone is normal on GitHub. The warning is there
# so the maintainer's own details don't slip in through a misconfigured
# clone. Other people's commits in history are never checked.
check_ident() { # $1 = label, $2 = "Name <email> epoch tz"
    local label="$1" ident="$2" email tz
    email="$(printf '%s' "$ident" | sed -E 's/.*<([^>]*)>.*/\1/')"
    tz="$(printf '%s' "$ident" | awk '{print $NF}')"
    case "$email" in
        # noreply@github.com: GitHub's own committer identity on commits it
        # makes (Dependabot branches, web merges); authors are still checked.
        *@users.noreply.github.com | noreply@anthropic.com | noreply@github.com) ;;
        *) warn "$label: email '$email' is public in the commit (set a noreply address in this clone's git config if you don't want that)" ;;
    esac
    [ "$tz" = "+0000" ] || warn "$label: timezone $tz is public in the commit (commit with TZ=UTC if you don't want that)"
}

if [ "$mode" = "staged" ]; then
    echo "public-safety: checking staged changes" >&2
    check_ident "author" "$(git var GIT_AUTHOR_IDENT)"
    check_ident "committer" "$(git var GIT_COMMITTER_IDENT)"
    while IFS= read -r -d '' path; do
        check_path "$path"
        printf '%s' "$path" | grep -qE "$skip_content" && continue
        scan_text "$path" < <(git diff --cached --no-color -U0 -- "$path" | grep '^+' | grep -v '^+++' | sed 's/^+//')
    done < <(git diff --cached --name-only -z --diff-filter=ACMR)
elif [ "$mode" = "range" ]; then
    echo "public-safety: checking what $range adds" >&2
    # Contributors' own git identities are their business; the noreply and
    # UTC rules apply to maintainers via the local hooks.
    while read -r c; do
        scan_text "commit $c message" < <(git log -1 --format='%B' "$c")
    done < <(git rev-list "$range")
    while IFS= read -r -d '' path; do
        check_path "$path"
        printf '%s' "$path" | grep -qE "$skip_content" && continue
        scan_text "$path" < <(git diff --no-color -U0 "$range" -- "$path" | grep '^+' | grep -v '^+++' | sed 's/^+//')
    done < <(git diff --name-only -z --diff-filter=ACMR "$range")
else
    echo "public-safety: checking all history (commits, messages, blobs)" >&2
    while read -r c; do
        scan_text "commit $c message" < <(git log -1 --format='%B' "$c")
        while IFS= read -r -d '' path; do check_path "$path"; done < <(git ls-tree -r -z --name-only "$c")
    done < <(git rev-list --all)
    declare -A seen=()
    while read -r c; do
        while read -r _ type hash path; do
            [ "$type" = "blob" ] || continue
            [ -n "${seen[$hash]:-}" ] && continue
            seen[$hash]=1
            printf '%s' "$path" | grep -qE "$skip_content" && continue
            scan_text "$path ($hash)" < <(git cat-file -p "$hash" | grep -I . 2>/dev/null)
        done < <(git ls-tree -r "$c" | sed 's/\t/ /')
    done < <(git rev-list --all)
fi

if [ "$findings" -gt 0 ]; then
    echo "public-safety: $findings finding(s). Nothing may be committed or pushed until they are resolved (docs/PUBLIC_REPO_SAFETY.md)." >&2
    exit 1
fi
echo "public-safety: clean" >&2
