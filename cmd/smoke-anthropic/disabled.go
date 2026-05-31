//go:build !dev_anthropic

package main

import (
	"fmt"
	"os"
)

// smoke-anthropic calls the real Anthropic API and is therefore a dev-only
// tool, excluded from production builds. This stub keeps the package buildable
// under `go build ./...` without the dev tag. Rebuild with `-tags dev_anthropic`
// to use the real smoke test.
func main() {
	fmt.Fprintln(os.Stderr, "smoke-anthropic is a dev-only tool; rebuild with -tags dev_anthropic")
	os.Exit(2)
}
