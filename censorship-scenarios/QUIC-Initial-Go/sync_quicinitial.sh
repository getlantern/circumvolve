#!/bin/sh
# Copies the quicinitial package from a lantern-box checkout into the harness,
# so evolved strategies compile against the code hysteria2x ships.
set -eu
src="${1:?usage: sync_quicinitial.sh /path/to/lantern-box}/protocol/quicinitial"
dst="$(cd "$(dirname "$0")" && pwd)/harness/quicinitial"
rm -f "$dst"/*.go
for f in "$src"/*.go; do
  case "$f" in *_test.go) continue ;; esac
  cp "$f" "$dst/"
done
