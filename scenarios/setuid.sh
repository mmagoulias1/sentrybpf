#!/bin/sh
# Drops to nobody, then calls setuid(0). The second call is the one the rule matches.
set -eu
docker run --rm --user 1000:1000 --name sentry-setuid python:3.12-slim \
    python -c 'import ctypes
ctypes.CDLL(None, use_errno=True).setuid(0)
'
