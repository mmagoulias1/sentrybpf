#!/bin/sh
# Compiles and runs a hello world. The binary is not placed in /tmp.
set -eu
docker run --rm --name sentry-benign-build --entrypoint bash gcc:14 -c \
    'echo "int main(void){return 0;}" > /hello.c && gcc -o /hello /hello.c && /hello'
