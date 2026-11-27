package loader

//go:generate go tool bpf2go -tags linux execve ../../bpf/execve.bpf.c -- -I../../bpf
