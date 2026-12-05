package main

import (
	"os"

	"g5d.dev/runcage/internal/injection"
	"g5d.dev/runcage/internal/keycmd"
	"g5d.dev/runcage/internal/runtime"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == injection.HookCommand {
		os.Exit(injection.Main(os.Args[2:], os.Stdin, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == keycmd.Command {
		os.Exit(keycmd.Main(os.Args[2:], os.Stdout, os.Stderr))
	}
	os.Exit(runtime.Main(os.Args[1:]))
}
