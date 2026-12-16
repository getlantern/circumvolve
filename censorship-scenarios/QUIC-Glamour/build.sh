#!/bin/sh
# Builds what the evaluator runs: the glamour CLI and glamour-loop for this
# host in bin/, glamour-loop for linux in evaluator_setup/harness, and the
# harness and OpenGFW docker images. The CLI is built from the glamour
# version harness/go.mod pins, so the two always agree; set GLAMOUR to a
# glamour checkout to build the CLI from it instead, when developing both.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$here/bin"
if [ -n "${GLAMOUR:-}" ]; then
	(cd "$GLAMOUR" && go build -o "$here/bin/glamour" ./cmd/glamour)
else
	(cd "$here/harness" && go build -o "$here/bin/glamour" github.com/getlantern/glamour/cmd/glamour)
fi
(cd "$here/harness" && go build -o "$here/bin/glamour-loop" .)
if [ "${SKIP_DOCKER:-}" = 1 ]; then
	exit 0
fi
# One platform for the harness image and the binary in it:
# DOCKER_DEFAULT_PLATFORM when set, else the daemon's own.
platform=${DOCKER_DEFAULT_PLATFORM:-linux/$(docker version --format '{{.Server.Arch}}')}
case $platform in
linux/arm64* | linux/aarch64*) arch=arm64 ;;
linux/amd64* | linux/x86_64*) arch=amd64 ;;
*)
	echo "build.sh: unsupported platform $platform" >&2
	exit 1
	;;
esac
(cd "$here/harness" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$here/evaluator_setup/harness/glamour-loop" .)
# Each image is labeled with what it was built from, and a run's snapshot
# refuses one whose label doesn't match (opengfw.py's SOURCE_LABEL).
label=org.circumvolve.quic-glamour.source
sha() {
	if command -v sha256sum >/dev/null; then d=$(sha256sum "$@"); else d=$(shasum -a 256 "$@"); fi
	d=${d%% *}
	[ ${#d} = 64 ] || { echo "build.sh: no SHA-256 of ${1:-stdin}" >&2; exit 1; }
	echo "$d"
}
# The digests go into variables first: a failed command substitution inside
# docker's arguments wouldn't stop the script, while a failed assignment
# does under set -e. The harness image's source is its Dockerfile and its
# glamour-loop: the SHA-256 of their two digests, space-separated
# (opengfw.harness_source).
opengfw=$here/../QUIC-SNI-Blocking/evaluator_setup/opengfw
dockerfile_sha=$(sha "$here/evaluator_setup/harness/Dockerfile.harness")
binary_sha=$(sha "$here/evaluator_setup/harness/glamour-loop")
harness_sha=$(printf '%s %s' "$dockerfile_sha" "$binary_sha" | sha)
opengfw_sha=$(sha "$opengfw/Dockerfile.opengfw")
docker build -q -t quic-glamour-harness:latest --platform "$platform" --label "$label=$harness_sha" \
	-f "$here/evaluator_setup/harness/Dockerfile.harness" "$here/evaluator_setup/harness"
docker build -q -t quic-glamour-opengfw:latest --label "$label=$opengfw_sha" \
	-f "$opengfw/Dockerfile.opengfw" "$opengfw"
