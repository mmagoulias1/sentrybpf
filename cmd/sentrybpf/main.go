package main

import (
	"fmt"
	"io"
	"os"

	"github.com/mmagoulias1/sentrybpf/internal/agent"
	"github.com/mmagoulias1/sentrybpf/internal/alert"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "run":
		err = run(os.Args[2:])
	case "summary":
		err = summary(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: sentrybpf run --rules rules/default.yaml [--output file]")
	fmt.Fprintln(os.Stderr, "       sentrybpf summary --input file")
	os.Exit(2)
}

func run(args []string) error {
	rulesPath := ""
	outputPath := ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--rules":
			i++
			if i >= len(args) {
				return fmt.Errorf("missing value for --rules")
			}
			rulesPath = args[i]
		case "--output":
			i++
			if i >= len(args) {
				return fmt.Errorf("missing value for --output")
			}
			outputPath = args[i]
		default:
			return fmt.Errorf("unknown argument %s", args[i])
		}
	}
	if rulesPath == "" {
		return fmt.Errorf("missing --rules")
	}

	var out io.Writer = os.Stdout
	if outputPath != "" {
		f, err := os.Create(outputPath)
		if err != nil {
			return err
		}
		defer f.Close()
		out = f
	}
	_, err := agent.Run(agent.Options{RulesPath: rulesPath, Output: out, Stats: os.Stderr})
	return err
}

func summary(args []string) error {
	input := ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--input":
			i++
			if i >= len(args) {
				return fmt.Errorf("missing value for --input")
			}
			input = args[i]
		default:
			return fmt.Errorf("unknown argument %s", args[i])
		}
	}
	var r io.Reader = os.Stdin
	if input != "" {
		f, err := os.Open(input)
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}
	s, err := alert.Summarize(r)
	if err != nil {
		return err
	}
	s.Format(os.Stdout)
	return nil
}
