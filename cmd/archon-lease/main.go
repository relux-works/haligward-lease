package main

import (
	"os"

	"github.com/relux-works/haligward-lease/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
