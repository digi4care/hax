#!/bin/sh
# Dev-only Docker wrapper for building/testing hax without host meson/ninja.
# NOT a production runtime/deployment image. Mounts this checkout (no source or
# secrets copied into the image) and runs as the current uid/gid.

set -eu

usage() {
    cat >&2 <<'EOF'
usage: scripts/docker-dev.sh build-image
       scripts/docker-dev.sh shell
       scripts/docker-dev.sh [--] <command> [args...]

Builds/uses a local dev image, bind-mounts this checkout at the same absolute
path, and runs as the current uid/gid so build outputs are owned by you.

The selected meson build dir is auto-configured on first use (dev preset:
-Ddefault_library=shared), so `make` works inside the container without host
meson/ninja.

Environment:
  HAX_DEV_IMAGE   image tag (default: hax-dev:local)
  BUILD_DIR       meson build dir (default: build-docker; /build*/ is gitignored)
  PREFIX          optional meson install prefix for first-time setup

Examples:
  scripts/docker-dev.sh build-image
  scripts/docker-dev.sh make
  scripts/docker-dev.sh scripts/check.py test <name>
  scripts/docker-dev.sh make tests
  scripts/docker-dev.sh shell
EOF
    exit 2
}

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
image=${HAX_DEV_IMAGE:-hax-dev:local}
dockerfile=$root/Dockerfile.dev
build_dir=${BUILD_DIR:-build-docker}

[ $# -ge 1 ] || usage

build_image() {
    docker build -f "$dockerfile" -t "$image" "$root"
}

cmd=$1
shift

case "$cmd" in
    -h|--help)
        usage
        ;;
    build-image)
        [ $# -eq 0 ] || usage
        build_image
        exit 0
        ;;
    shell)
        [ $# -eq 0 ] || usage
        set -- bash
        ;;
    --)
        [ $# -ge 1 ] || usage
        ;;
    *)
        set -- "$cmd" "$@"
        ;;
esac

# Build on demand so the interface works on a fresh machine.
if ! docker image inspect "$image" >/dev/null 2>&1; then
    build_image
fi

# Run as host uid/gid so bind-mounted outputs are not root-owned. No Docker
# socket, no privileged mode, no host networking.
uid=$(id -u)
gid=$(id -g)

tty_flags=
if [ -t 0 ] && [ -t 1 ]; then
    tty_flags=-it
fi

# Auto-setup the meson build dir on first use (matches the dev preset used by
# the default `build` directory). This keeps `make` working for non-preset dir
# names such as the default build-docker.
exec docker run --rm --init $tty_flags \
    --user "$uid:$gid" \
    -e HOME=/tmp \
    -e "BUILD_DIR=$build_dir" \
    -e "PREFIX=${PREFIX:-}" \
    -e GIT_CONFIG_COUNT=1 \
    -e GIT_CONFIG_KEY_0=safe.directory \
    -e GIT_CONFIG_VALUE_0="$root" \
    -v "$root:$root" \
    -w "$root" \
    "$image" \
    sh -c 'if [ ! -f "$BUILD_DIR/meson-private/coredata.dat" ]; then
        if [ -n "${PREFIX:-}" ]; then
            meson setup "$BUILD_DIR" -Ddefault_library=shared --prefix="$PREFIX"
        else
            meson setup "$BUILD_DIR" -Ddefault_library=shared
        fi
    fi
    exec "$@"' -- "$@"
