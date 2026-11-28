#!/bin/sh
# Connects to localhost on a port that is not on the allowlist. Nothing is listening.
set -eu
docker run --rm --name sentry-connect python:3.12-slim \
    python -c 'import socket
s=socket.socket()
try:
    s.connect(("127.0.0.1", 9))
except OSError:
    pass
s.close()
'
