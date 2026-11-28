#!/bin/sh
# Serves files inside the container and does not connect out.
set -eu
docker rm -f sentry-benign-web >/dev/null 2>&1 || true
docker run -d --name sentry-benign-web python:3.12-slim python -m http.server 8080 >/dev/null
sleep 3
docker rm -f sentry-benign-web >/dev/null
