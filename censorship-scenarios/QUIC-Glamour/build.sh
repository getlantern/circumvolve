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
case $(docker version --format '{{.Server.Arch}}') in
arm64 | aarch64) arch=arm64 ;;
*) arch=amd64 ;;
esac
(cd "$here/harness" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$here/evaluator_setup/harness/glamour-loop" .)
docker build -q -t quic-glamour-harness:latest -f "$here/evaluator_setup/harness/Dockerfile.harness" "$here/evaluator_setup/harness"
opengfw=$here/../QUIC-SNI-Blocking/evaluator_setup/opengfw
docker build -q -t opengfw:latest -f "$opengfw/Dockerfile.opengfw" "$opengfw"
