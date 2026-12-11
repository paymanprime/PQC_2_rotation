#!/bin/sh
# Keep the embedded Chrome Root Store pinned to a Chromium commit.
#
#   scripts/rootstore.sh verify           local files match SOURCE
#   scripts/rootstore.sh verify-remote    ...and match the Chromium tree at the pinned commit
#   scripts/rootstore.sh update [COMMIT]  fetch both files at COMMIT (default: Chromium main
#                                         now) and rewrite them and SOURCE
#
# The files come from raw.githubusercontent.com (the Chromium mirror on
# GitHub). Nothing is fetched at run time: the service embeds the files.
set -eu

dir="$(cd "$(dirname "$0")/.." && pwd)/internal/chain/chromeroots"
src="$dir/SOURCE"
repo=chromium/chromium
path=net/data/ssl/chrome_root_store
files="root_store.certs root_store.textproto"

field() { sed -n "s/^$1=//p" "$src"; }
sha() { sha256sum "$1" | cut -d' ' -f1; }
fetch() { # commit file dest
	curl -fsS --retry 3 -o "$3" "https://raw.githubusercontent.com/$repo/$1/$path/$2"
}

verify_local() {
	for f in $files; do
		want=$(field "$f.sha256")
		got=$(sha "$dir/$f")
		if [ "$want" != "$got" ]; then
			echo "rootstore: $f has SHA-256 $got; SOURCE says $want" >&2
			exit 1
		fi
	done
	echo "rootstore: embedded files match SOURCE (commit $(field commit), version $(field version_major))"
}

case "${1:-}" in
verify)
	verify_local
	;;
verify-remote)
	verify_local
	commit=$(field commit)
	tmp=$(mktemp -d)
	trap 'rm -r "$tmp"' EXIT
	for f in $files; do
		fetch "$commit" "$f" "$tmp/$f"
		if ! cmp -s "$tmp/$f" "$dir/$f"; then
			echo "rootstore: $f differs from $repo@$commit" >&2
			exit 1
		fi
	done
	echo "rootstore: embedded files match $repo@$commit"
	;;
update)
	commit=${2:-$(git ls-remote "https://github.com/$repo" refs/heads/main | cut -f1)}
	case "$commit" in
	[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*) ;;
	*) echo "rootstore: not a commit: $commit" >&2; exit 1 ;;
	esac
	tmp=$(mktemp -d)
	trap 'rm -r "$tmp"' EXIT
	for f in $files; do fetch "$commit" "$f" "$tmp/$f"; done
	old=$(field version_major)
	new=$(sed -n 's/^version_major:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$tmp/root_store.textproto" | head -1)
	[ -n "$new" ] || { echo "rootstore: no version_major in the fetched textproto" >&2; exit 1; }
	changed=no
	for f in $files; do cmp -s "$tmp/$f" "$dir/$f" || changed=yes; done
	if [ "$changed" = no ]; then
		echo "rootstore: unchanged at $commit (version $old); SOURCE left as it is"
		exit 0
	fi
	for f in $files; do cp "$tmp/$f" "$dir/$f"; done
	{
		sed -n '1,/^repository=/p' "$src" | sed '$d'
		echo "repository=https://github.com/$repo"
		echo "path=$path"
		echo "commit=$commit"
		echo "fetched=$(date -u +%Y-%m-%d)"
		echo "version_major=$new"
		for f in $files; do echo "$f.sha256=$(sha "$dir/$f")"; done
	} >"$tmp/SOURCE"
	cp "$tmp/SOURCE" "$src"
	echo "rootstore: updated to $repo@$commit: version $old -> $new"
	;;
*)
	sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
	exit 2
	;;
esac
