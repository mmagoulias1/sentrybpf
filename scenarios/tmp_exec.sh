#!/bin/sh
# Copies a harmless binary into the temp directories and runs it.
set -eu
docker run --rm --name sentry-tmp \
    --tmpfs /tmp:rw,exec,mode=1777 \
    --tmpfs /dev/shm:rw,exec,mode=1777 \
    python:3.12-slim \
    python -c 'import os, shutil, sys
print("scenario-start", flush=True)
shutil.copy("/usr/local/bin/python3", "/tmp/sentry-true")
os.chmod("/tmp/sentry-true", 0o755)
if os.fork() == 0:
    try:
        os.execv("/tmp/sentry-true", ["sentry-true", "-c", "print(123)"])
    except OSError as exc:
        print("exec-failed", exc, flush=True)
        os._exit(1)
os.wait()
print("scenario-done", flush=True)
shutil.copy("/usr/local/bin/python3", "/dev/shm/sentry-true")
os.chmod("/dev/shm/sentry-true", 0o755)
if os.fork() == 0:
    try:
        os.execv("/dev/shm/sentry-true", ["sentry-true", "-c", "print(456)"])
    except OSError as exc:
        print("shm-exec-failed", exc, flush=True)
        os._exit(1)
os.wait()
'
