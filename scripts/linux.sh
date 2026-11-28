#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
exec docker run --rm --privileged --pid=host \
    -e HOST_SRC="$PWD" \
    -v /var/run/docker.sock:/var/run/docker.sock \
    -v "$PWD":/src \
    -v sentrybpf-gocache:/root/.cache/go-build \
    -v sentrybpf-gomod:/root/go/pkg/mod \
    -w /src \
    sentrybpf-dev "$@"
