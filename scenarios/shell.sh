#!/bin/sh
# A non-shell process replaces itself with sh. The parent is not a shell entrypoint.
set -eu
docker run --rm --name sentry-shell python:3.12-slim \
    python -c 'import os
pid=os.fork()
if pid == 0:
    os.execv("/bin/sh", ["sh", "-c", "true"])
os.waitpid(pid, 0)
'
