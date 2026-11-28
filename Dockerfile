FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        clang \
        clang-format \
        curl \
        docker.io \
        gcc \
        git \
        libc6-dev \
        libbpf-dev \
        linux-tools-common \
        linux-tools-generic \
        llvm \
        make \
        python3 \
    && rm -rf /var/lib/apt/lists/*

ARG GO_VERSION=1.27.4
RUN arch="$(dpkg --print-architecture)" \
    && case "$arch" in amd64) goarch=amd64 ;; arm64) goarch=arm64 ;; *) echo "unsupported $arch" >&2; exit 1 ;; esac \
    && curl -fsSL -o /tmp/go.tgz "https://go.dev/dl/go${GO_VERSION}.linux-${goarch}.tar.gz" \
    && rm -rf /usr/local/go \
    && tar -C /usr/local -xzf /tmp/go.tgz \
    && rm /tmp/go.tgz
ENV PATH=/usr/local/go/bin:${PATH}

COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 755 /usr/local/bin/docker-entrypoint.sh

WORKDIR /src
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["bash"]
