#!/usr/bin/env bash
# New synthetic PostgreSQL cluster; no existing database and no real credentials.
set -euo pipefail
test "$#" -eq 3 || { echo "usage: $0 CORE_REPO AIGOV_BINARY PG_BIN_DIR" >&2; exit 2; }
HERE="$(cd "$(dirname "$0")" && pwd)"
CORE="$(realpath "$1")"
BINARY="$(realpath "$2")"
PGBIN="$(realpath "$3")"
[[ "$(git -C "$CORE" rev-parse HEAD)" == 296fc39571f77113e5ef5fee9c41a51b729d9056 ]] || exit 3
[[ "$(git -C "$HERE/upstream" rev-parse HEAD)" == 089ed468cf3ed0322acc66b0211f26d9d90dbf60 ]] || exit 3
[[ -z "$(git -C "$CORE" status --porcelain --untracked-files=no)" ]] || exit 3
STATE="$(mktemp -d /tmp/dojo-pg-XXXXXXXX)"
trap '"$PGBIN/pg_ctl" -D "$STATE/data" -m fast stop >/dev/null 2>&1 || true; rm -rf -- "$STATE"' EXIT
chmod 700 "$STATE"
PASS="$("$HERE/upstream/.venv/bin/python" -c 'import secrets; print(secrets.token_hex(24))')"
printf '%s\n' "$PASS" > "$STATE/pw"
chmod 600 "$STATE/pw"
"$PGBIN/initdb" -D "$STATE/data" -U synthetic --auth-host=scram-sha-256 --auth-local=trust --pwfile="$STATE/pw" >"$STATE/init.log" 2>&1
"$PGBIN/pg_ctl" -D "$STATE/data" -l "$STATE/postgres.log" -o "-h 127.0.0.1 -p 18918 -c unix_socket_directories=" -w start >/dev/null || { tail -30 "$STATE/postgres.log" >&2; exit 1; }
PGPASSWORD="$PASS" "$PGBIN/createdb" -h 127.0.0.1 -p 18918 -U synthetic dojotest
# API keys and inherited networking environment are removed for fixture execution.
env -i HOME="$HOME" PATH="$PATH" LANG=C.UTF-8 PYTHONPATH="$CORE/python" \
 "$HERE/upstream/.venv/bin/python" "$HERE/replay.py" --binary "$BINARY" \
 --database-url "postgres://synthetic:$PASS@127.0.0.1:18918/dojotest" --output "$HERE/paired.json"
"$HERE/upstream/.venv/bin/python" "$HERE/verify_results.py" "$HERE/paired.json"
