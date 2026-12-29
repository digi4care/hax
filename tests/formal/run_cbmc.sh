#!/bin/sh
# Run CBMC on the QA provider-fallback reference state-machine harness.
# CBMC is never a project dependency; pass CBMC=/path/to/cbmc to override discovery.
# Extra arguments ("$@") are forwarded to CBMC (e.g. --cover property, --show-properties).
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
CBMC_DEFAULT=/nix/store/rmzg3hyis30zicqa21cz8mi3ga6wygkc-cbmc-6.11.0/bin/cbmc
if [ -z "${CBMC:-}" ]; then
    if [ -x "$CBMC_DEFAULT" ]; then
        CBMC=$CBMC_DEFAULT
    else
        CBMC=cbmc
    fi
fi

UNWIND=${UNWIND:-12}
exec "$CBMC" "$ROOT/tests/formal/provider_fallback_model.c" \
    --unwind "$UNWIND" \
    --bounds-check \
    --pointer-check \
    --div-by-zero-check \
    --signed-overflow-check \
    --float-overflow-check \
    "$@"
