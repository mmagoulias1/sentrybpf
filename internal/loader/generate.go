package loader

//go:generate go tool bpf2go -tags linux sentry ../../bpf/sentry.bpf.c -- -I../../bpf
