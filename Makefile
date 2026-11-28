.PHONY: build generate test scenarios benign bench fmt clean

BPFTOOL ?= bpftool

build: generate
	go build -o sentrybpf ./cmd/sentrybpf

test: generate
	go test ./...
	go vet ./...

scenarios: build
	./scenarios/run.sh

benign: build
	./benign/run.sh

bench: build
	./bench/run.sh

fmt:
	gofmt -w cmd internal
	clang-format -i bpf/sentry.bpf.c bpf/event.h

bpf/vmlinux.h:
	@set -e; \
	tool="$(BPFTOOL)"; \
	if ! command -v $$tool >/dev/null 2>&1 || ! $$tool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h.tmp 2>/dev/null; then \
		tool=$$(find /usr/lib/linux-tools /usr/lib/linux-tools-* -type f -name bpftool 2>/dev/null | head -1); \
		test -n "$$tool"; \
		$$tool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h.tmp; \
	fi; \
	mv bpf/vmlinux.h.tmp bpf/vmlinux.h

generate: bpf/vmlinux.h
	go generate ./internal/loader/

clean:
	rm -f sentrybpf bpf/vmlinux.h bpf/vmlinux.h.tmp bench/load
	rm -f internal/loader/sentry_bpfel.go internal/loader/sentry_bpfeb.go
	rm -f internal/loader/sentry_bpfel.o internal/loader/sentry_bpfeb.o
