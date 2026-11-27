package main

import (
	"fmt"
	"os"

	"github.com/mmagoulias1/sentrybpf/internal/loader"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] != "run" {
		fmt.Fprintln(os.Stderr, "usage: sentrybpf run")
		os.Exit(2)
	}

	if err := loader.Run(os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
