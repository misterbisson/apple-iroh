#!/usr/bin/env bash
#
# Links a program that calls the library against every slice of the built
# xcframework, with the frameworks and libraries `README.md` tells a consumer
# to name and no others.
#
# **A static library builds without anything resolving what it leaves
# undefined.** iroh 1.7.0 began calling `res_9_ninit` on iOS and tvOS, the
# build was green, and the first thing to fail would have been the consumer's
# device build. When this fails, the consumer's link line has to change: say so
# in `README.md` and here.
set -euo pipefail
cd "$(dirname "$0")"

FRAMEWORK=build/AppleIroh.xcframework
LINK=(-framework CoreFoundation -framework Security -framework SystemConfiguration
	-framework Network -lc++ -lresolv)

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Every function in the header, so none is dropped before it is resolved.
{
	echo '#include "apple_iroh.h"'
	echo 'const void *const all[] = {'
	grep -oE 'apple_iroh_[a-z0-9_]+\(' include/apple_iroh.h | tr -d '(' | sort -u | sed 's/.*/(const void *)&,/'
	echo '};'
	echo 'int main(int argc, char **argv) { return all[argc] == 0; }'
} >"$work/main.c"

check() {
	local slice=$1 sdk=$2 triple=$3
	xcrun -sdk "$sdk" clang -target "$triple" -I "$FRAMEWORK/$slice/Headers" \
		"$work/main.c" "$FRAMEWORK/$slice/libapple_iroh.a" "${LINK[@]}" -o "$work/out"
	echo "links: $slice $triple"
}

check ios-arm64 iphoneos arm64-apple-ios18.0
check ios-arm64_x86_64-simulator iphonesimulator arm64-apple-ios18.0-simulator
check ios-arm64_x86_64-simulator iphonesimulator x86_64-apple-ios18.0-simulator
check macos-arm64_x86_64 macosx arm64-apple-macos15.0
check macos-arm64_x86_64 macosx x86_64-apple-macos15.0
check tvos-arm64 appletvos arm64-apple-tvos18.0
check tvos-arm64-simulator appletvsimulator arm64-apple-tvos18.0-simulator
