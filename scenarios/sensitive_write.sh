#!/bin/sh
# Creates fixture files inside the container and opens them for write.
set -eu
docker run --rm --name sentry-write python:3.12-slim \
    python -c 'import os
base="/var/tmp/sentrybpf-fixtures"
os.makedirs(base+"/ssh", exist_ok=True)
for path in (base+"/passwd", base+"/shadow", base+"/ssh/key"):
    fd=os.open(path, os.O_WRONLY|os.O_CREAT, 0o600)
    os.write(fd, b"fixture\n")
    os.close(fd)
'
