#!/bin/sh
# Builds what the evaluator runs: the glamour CLI and the two harnesses
# (harnesses.py), glamour-loop from harness/ and glamour-eval from
# lantern-box, each for this host and for the linux/amd64 VPSes in bin/ and
# for the harness images in evaluator_setup/harness; and the harness,
# OpenGFW and CensorLab docker images. The CLI is built from the glamour
# version harness/go.mod pins; set GLAMOUR to a glamour checkout to build
# the CLI from it instead, when developing both. glamour-eval is built from
# the lantern-box commit pinned below, fetched with your own git
# credentials; set LANTERN_BOX to a lantern-box checkout to build from it,
# as it stands, instead. SKIP_DOCKER=1 builds no image; SKIP_CENSORLAB=1
# skips CensorLab's; SKIP_GLAMOUR_EVAL=1 skips glamour-eval and its image,
# for offline runs with glamour-loop only.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$here/bin"
if [ -n "${GLAMOUR:-}" ]; then
	(cd "$GLAMOUR" && go build -o "$here/bin/glamour" ./cmd/glamour)
else
	(cd "$here/harness" && go build -o "$here/bin/glamour" github.com/getlantern/glamour/cmd/glamour)
fi
(cd "$here/harness" && go build -o "$here/bin/glamour-loop" .)
# Each harness for a live run's vantage points and test server, which are
# linux/amd64 VPSes (DESIGN.md §19.10).
(cd "$here/harness" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o "$here/bin/glamour-loop-linux-amd64" .)

# LANTERN_BOX_PIN: the lantern-box commit glamour-eval is built from. This
# is the only place it is set.
lantern_box_commit=751970ae9d370878ee970af08e7a765139e4842d
lantern_box_repo=https://github.com/getlantern/lantern-box
eval_images=
[ "${SKIP_GLAMOUR_EVAL:-}" = 1 ] || eval_images=1

# The pinned commit, exactly, in a checkout of build.sh's own.
fetch_lantern_box() {
	lantern_box=$here/.lantern-box
	[ -d "$lantern_box/.git" ] || git init -q "$lantern_box"
	have=$(git --git-dir="$lantern_box/.git" rev-parse -q --verify HEAD 2>/dev/null || true)
	if [ "$have" != "$lantern_box_commit" ]; then
		GIT_TERMINAL_PROMPT=0 git -C "$lantern_box" fetch -q --depth 1 "$lantern_box_repo" "$lantern_box_commit" || {
			echo "build.sh: can't fetch lantern-box $lantern_box_commit from $lantern_box_repo. Check your git" \
				"access to it (gh auth setup-git), or set LANTERN_BOX to a checkout, or SKIP_GLAMOUR_EVAL=1" >&2
			exit 1
		}
	fi
	git -C "$lantern_box" checkout -q --force --detach "$lantern_box_commit"
	git -C "$lantern_box" clean -qfdx
	have=$(git --git-dir="$lantern_box/.git" rev-parse HEAD)
	[ "$have" = "$lantern_box_commit" ] || {
		echo "build.sh: $lantern_box is at $have, not lantern-box $lantern_box_commit" >&2
		exit 1
	}
}

# The glamour version a module's build uses, a replacement included.
glamour_version() {
	(cd "$1" && go list -m -f '{{if .Replace}}{{.Replace.Path}}@{{.Replace.Version}}{{else}}{{.Version}}{{end}}' \
		github.com/getlantern/glamour)
}

# build_eval OUT, with GOOS and the rest from the environment. lantern-box
# is built in its own module, whose replace directives `go install` ignores.
build_eval() {
	(cd "$lantern_box" && go build -tags with_quic -ldflags "-s -w" -o "$1" ./cmd/glamour-eval) || {
		echo "build.sh: glamour-eval didn't build from $lantern_box (GOOS=${GOOS:-} GOARCH=${GOARCH:-}" \
			"CGO_ENABLED=${CGO_ENABLED:-})" >&2
		exit 1
	}
}

if [ -n "$eval_images" ]; then
	if [ -n "${LANTERN_BOX:-}" ]; then
		[ -d "$LANTERN_BOX/cmd/glamour-eval" ] || {
			echo "build.sh: LANTERN_BOX=$LANTERN_BOX has no cmd/glamour-eval" >&2
			exit 1
		}
		lantern_box=$(cd "$LANTERN_BOX" && pwd)
		echo "build.sh: glamour-eval from $lantern_box, not the pinned lantern-box $lantern_box_commit" >&2
	else
		fetch_lantern_box
	fi
	# `glamour check` judges what glamour-eval runs, so both must be the
	# same glamour: harness/go.mod follows lantern-box's.
	ours=$(glamour_version "$here/harness")
	theirs=$(glamour_version "$lantern_box")
	if [ -z "$ours" ] || [ "$ours" != "$theirs" ]; then
		echo "build.sh: harness/go.mod pins glamour $ours, and lantern-box pins $theirs: they must match." \
			"Run 'go get github.com/getlantern/glamour@$theirs && go mod tidy' in harness/" >&2
		exit 1
	fi
	if [ -n "${GLAMOUR:-}" ]; then
		echo "build.sh: warning: the glamour CLI is from $GLAMOUR, and glamour-eval runs glamour $theirs" >&2
	fi
	build_eval "$here/bin/glamour-eval"
	(export CGO_ENABLED=0 GOOS=linux GOARCH=amd64 && build_eval "$here/bin/glamour-eval-linux-amd64")
fi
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
if [ -n "$eval_images" ]; then
	(export CGO_ENABLED=0 GOOS=linux GOARCH=$arch && build_eval "$here/evaluator_setup/harness/glamour-eval")
fi
# Each image is labeled with what it was built from, and a run's snapshot
# refuses one whose label doesn't match (middlebox.py's SOURCE_LABEL).
label=org.circumvolve.quic-glamour.source
sha() {
	if command -v sha256sum >/dev/null; then d=$(sha256sum "$@"); else d=$(shasum -a 256 "$@"); fi
	d=${d%% *}
	[ ${#d} = 64 ] || { echo "build.sh: no SHA-256 of ${1:-stdin}" >&2; exit 1; }
	echo "$d"
}
# The digests go into variables first: a failed command substitution inside
# docker's arguments wouldn't stop the script, while a failed assignment
# does under set -e. A harness image's source is the Dockerfile and its
# harness binary: the SHA-256 of their two digests, space-separated
# (middlebox.harness_source).
opengfw=$here/../QUIC-SNI-Blocking/evaluator_setup/opengfw
dockerfile_sha=$(sha "$here/evaluator_setup/harness/Dockerfile.harness")
opengfw_sha=$(sha "$opengfw/Dockerfile.opengfw")
harness_image() {
	binary_sha=$(sha "$here/evaluator_setup/harness/$2")
	harness_sha=$(printf '%s %s' "$dockerfile_sha" "$binary_sha" | sha)
	docker build -q -t "$1" --platform "$platform" --label "$label=$harness_sha" --build-arg "HARNESS=$2" \
		-f "$here/evaluator_setup/harness/Dockerfile.harness" "$here/evaluator_setup/harness"
}
harness_image quic-glamour-harness:latest glamour-loop
if [ -n "$eval_images" ]; then
	harness_image quic-glamour-harness-eval:latest glamour-eval
fi
docker build -q -t quic-glamour-opengfw:latest --label "$label=$opengfw_sha" \
	-f "$opengfw/Dockerfile.opengfw" "$opengfw"
# CensorLab (DESIGN.md §19.9): the flake's slim image (the repository's
# Dockerfile bundles Zeek, Suricata and Snort and needs over 12 GB) from the
# pinned commit, labeled with its source, which a run's snapshot checks
# (middlebox.CENSORLAB_SOURCE). An image already labeled so is kept. With
# CENSORLAB_IMAGE naming a loaded image built from that commit, such as
# censorlab-live:latest from an earlier `nix build .#docker-live`, it is
# relabeled; otherwise the flake at the pinned revision is built in a
# nixos/nix container, about 8 minutes cold, and loaded.
if [ "${SKIP_CENSORLAB:-}" = 1 ]; then
	exit 0
fi
censorlab_repo=https://github.com/SPIN-UMass/censorlab
censorlab_commit=cdeb63f8b0178541aa3bf420a52a3de652aeab47
censorlab_source=$censorlab_repo@$censorlab_commit#docker-live
censorlab_tag=quic-glamour-censorlab:latest
have=$(docker image inspect --format "{{ index .Config.Labels \"$label\" }}" "$censorlab_tag" 2>/dev/null || true)
if [ "$have" != "$censorlab_source" ]; then
	src=${CENSORLAB_IMAGE:-}
	if [ -z "$src" ]; then
		# Nix fetches the pinned revision itself, so no local tree, edited
		# or not, can stand in for it.
		work=$here/.censorlab
		mkdir -p "$work/out"
		docker run --rm -v "$work/out:/out" nixos/nix sh -c \
			"nix --extra-experimental-features 'nix-command flakes' build 'github:SPIN-UMass/censorlab/$censorlab_commit#docker-live' --option cores 4 --option max-jobs 1 -o /tmp/result && cp -L /tmp/result /out/censorlab-live.tar.gz"
		src=$(docker load -q -i "$work/out/censorlab-live.tar.gz" | sed -n 's/^Loaded image: //p' | tail -n 1)
		[ -n "$src" ] || { echo "build.sh: docker load named no image" >&2; exit 1; }
	fi
	printf 'FROM %s\n' "$src" | docker build -q --label "$label=$censorlab_source" -t "$censorlab_tag" -
fi
