#!/bin/sh
# Starts or stops a scratch PostgreSQL 16 server for the database tests.
#   eval "$(scripts/pgtest.sh start)"   starts it and exports PGTEST_URL
#   scripts/pgtest.sh stop              stops it and deletes its files
# Needs the PostgreSQL 16 server binaries (Ubuntu: postgresql-16; present on
# GitHub's ubuntu-24.04 runners) and a user other than root. Connections
# over TCP need a password (SCRAM), so the tests can check the
# application role's login; the scratch superuser's password is printed in
# PGTEST_URL and is good only for this server.
set -eu
PGBIN=${PGBIN:-/usr/lib/postgresql/16/bin}
DIR=${PGTEST_DIR:-${TMPDIR:-/tmp}/rotation-pgtest}
PORT=${PGTEST_PORT:-54329}
case "${1:-}" in
start)
  if [ -f "$DIR/data/postmaster.pid" ]; then
    echo "export PGTEST_URL='$(cat "$DIR/url")'"
    exit 0
  fi
  rm -rf "$DIR" && mkdir -p "$DIR/sock"
  pw=$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')
  printf '%s\n' "$pw" > "$DIR/pw"
  "$PGBIN/initdb" -D "$DIR/data" -U postgres --auth-local=trust --auth-host=scram-sha-256 --pwfile="$DIR/pw" >/dev/null
  "$PGBIN/pg_ctl" -D "$DIR/data" -l "$DIR/log" -w \
    -o "-k $DIR/sock -p $PORT -c listen_addresses=127.0.0.1 -c fsync=off -c max_connections=200" start >/dev/null
  url="postgres://postgres:$pw@127.0.0.1:$PORT/postgres?sslmode=disable"
  printf '%s\n' "$url" > "$DIR/url"
  echo "export PGTEST_URL='$url' PGHOST='$DIR/sock' PGPORT='$PORT'"
  ;;
stop)
  [ -d "$DIR/data" ] && "$PGBIN/pg_ctl" -D "$DIR/data" -m fast stop >/dev/null || true
  rm -rf "$DIR"
  ;;
*) echo "usage: $0 start|stop" >&2; exit 2 ;;
esac
