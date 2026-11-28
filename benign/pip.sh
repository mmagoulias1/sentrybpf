#!/bin/sh
# Installs a small pure-Python package from the network on port 443.
set -eu
docker run --rm --name sentry-benign-pip python:3.12-slim \
    pip install --no-cache-dir --disable-pip-version-check six==1.16.0
