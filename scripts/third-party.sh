#!/bin/sh
# Checks, or refreshes, the third-party source under third_party/ against
# upstream at the commit recorded in third_party/README.md.
#   scripts/third-party.sh verify   clone upstream and compare every file
#   scripts/third-party.sh update   replace the copy with upstream
set -eu
cd "$(dirname "$0")/.."
REPO=https://github.com/lib/pq
COMMIT=1f3e3d92865dd313b4e146968684d7e3836c76e8
TAG=v1.12.3
DIR=third_party/pq

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git -c advice.detachedHead=false clone -q --depth 1 --branch "$TAG" "$REPO" "$tmp/src"
got=$(git -C "$tmp/src" rev-parse HEAD)
[ "$got" = "$COMMIT" ] || { echo "tag $TAG is now $got, not $COMMIT: stop and review" >&2; exit 1; }
rm -rf "$tmp/src/.git"
case "${1:-verify}" in
verify)
  if diff -r "$tmp/src" "$DIR" > "$tmp/diff"; then
    echo "third_party/pq matches $REPO at $TAG ($COMMIT)"
  else
    cat "$tmp/diff" >&2
    echo "third_party/pq differs from upstream" >&2
    exit 1
  fi ;;
update)
  rm -rf "$DIR"
  cp -R "$tmp/src" "$DIR"
  echo "third_party/pq replaced with $REPO at $TAG" ;;
*) echo "usage: $0 verify|update" >&2; exit 2 ;;
esac
