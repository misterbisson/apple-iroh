#!/usr/bin/env bash
#
# Fails if a built archive holds the name of any of n0's servers.
#
# iroh carries n0's relays and lookup as defaults, and this library uses none
# of them (`apple_iroh_start`). Whatever isn't used is dropped when the archive
# is built, names and all, so a name that is there is a way back to them.
#
#   ./n0-check.sh                 every slice of build/AppleIroh.xcframework
#   ./n0-check.sh <file> ...      these files, an app's own binary among them
set -euo pipefail

if [ $# -eq 0 ]; then
	cd "$(dirname "$0")"
	set -- build/AppleIroh.xcframework/*/libapple_iroh.a
fi

found=0
for file in "$@"; do
	[ -f "$file" ] || { echo "no such file: $file" >&2; exit 2; }
	# Into a file, because `grep -q` closing a pipe early reads as a failure here.
	names="$(strings -a - "$file" | LC_ALL=C grep -oE '[a-z0-9.-]*(iroh\.(link|network)|n0\.computer)' | sort -u || true)"
	if [ -n "$names" ]; then
		found=1
		echo "$file names n0's servers:"
		sed 's/^/  /' <<<"$names"
	else
		echo "no n0 server named: $file"
	fi
done
exit $found
