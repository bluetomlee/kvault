#!/bin/sh
# Builds kvault so that the same source gives the same file, byte for byte,
# on any machine with the same Go version: no build paths, no VCS stamp, no
# build ID, no C code. Writes dist/kvault-<os>-<arch> and dist/SHA256SUMS.
#
#   ./build.sh            build for this machine
#   ./build.sh all        build for macOS and Linux, arm64 and amd64
#   ./build.sh verify     build twice into separate directories and compare
#
# Anyone can check a published binary by running this on the same source
# and Go version and comparing dist/SHA256SUMS. Signing the checksum file
# is left to whoever publishes (for example: minisign -S -m dist/SHA256SUMS).
set -eu
cd "$(dirname "$0")"

build() { # os arch outdir
	mkdir -p "$3"
	CGO_ENABLED=0 GOOS="$1" GOARCH="$2" GOFLAGS=-mod=readonly \
		go build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o "$3/kvault-$1-$2" .
}

sums() { # dir
	( cd "$1" && shasum -a 256 kvault-* > SHA256SUMS && cat SHA256SUMS )
}

case "${1:-}" in
all)
	for target in darwin/arm64 darwin/amd64 linux/arm64 linux/amd64; do
		build "${target%/*}" "${target#*/}" dist
	done
	sums dist
	;;
verify)
	a=$(mktemp -d) b=$(mktemp -d)
	os=$(go env GOOS) arch=$(go env GOARCH)
	build "$os" "$arch" "$a"
	# A second build from a copy of the source in another place, with a
	# cold build cache: the path and the cache must not show in the result.
	src=$(mktemp -d) cache=$(mktemp -d)
	cp ./*.go go.mod "$src"/
	( cd "$src" && CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" GOCACHE="$cache" GOFLAGS=-mod=readonly \
		go build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o "$b/kvault-$os-$arch" . )
	one=$(shasum -a 256 "$a/kvault-$os-$arch" | cut -d' ' -f1)
	two=$(shasum -a 256 "$b/kvault-$os-$arch" | cut -d' ' -f1)
	echo "first:  $one"
	echo "second: $two"
	[ "$one" = "$two" ] && echo "reproducible" || { echo "NOT reproducible"; exit 1; }
	;;
"")
	build "$(go env GOOS)" "$(go env GOARCH)" dist
	sums dist
	;;
*)
	echo "usage: ./build.sh [all|verify]" >&2
	exit 2
	;;
esac
