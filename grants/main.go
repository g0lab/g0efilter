// Package main is the entrypoint for g0efilter-grants: the approval service,
// the per-workload relay, the agent's MCP server and their CLI.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/g0lab/g0efilter/grants/internal/cli"
)

// Set by the release build via ldflags.
//
//nolint:gochecknoglobals // build metadata
var (
	version = "0.0.0-dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	build := cli.Build{Version: version, Commit: commit, Date: date}
	code := cli.Run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr, build)

	stop()
	os.Exit(code)
}
