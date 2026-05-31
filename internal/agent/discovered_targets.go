package agent

import (
	"net/url"
	"strings"

	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// Discovered-actionable-targets prompt block.
//
// Why this exists: observed failure mode in flag_command verify runs.
// Substrate auto-extracts JS bundle paths and inline /api/* URLs into
// findings on turn 1 (kind=html_script_src, html_link_href, url_path,
// endpoint_fetch). Those findings are technically in the strategist
// prompt context, BUT by turn 5 they are buried under 100+ events of
// prior tool output and the model defaults back to repeatedly
// curl'ing the root URL.
//
// This file computes the set of URLs / paths the substrate has
// discovered that have NOT yet appeared as the target of a subsequent
// shell_exec invocation, and the strategist prompt template re-promotes
// them to top-of-prompt every turn until they're acted on.
//
// Same shape as the recon-coverage forcing function (strategist.go
// reconCoverageStatus). Soft forcing -- doesn't refuse plans, just
// makes the gap loud at the top of the prompt.

// unprobedTargetsKinds are the finding kinds that count as
// "discovered URLs / paths the agent has not used yet".
var unprobedTargetsKinds = map[string]bool{
	"html_script_src": true, // JS bundle URL surfaced from <script src=>
	"html_link_href":  true, // stylesheet / asset URL from <link href=>
	"url_path":        true, // /path/foo grep'd from response body
	"endpoint_fetch":  true, // fetch("/api/...") from JS source
}

// discoveredUnprobedTargets returns the deduplicated, ordered set of
// asset paths/URLs that have been discovered in findings but NOT yet
// targeted by a subsequent shell_exec call.
//
// "Targeted by" = the discovered string appears as a substring of any
// arg in any shell_exec invocation that came AFTER the discovery event.
// We use substring match (not exact equality) because the model may
// fetch /static/foo.js as a relative path or http://target/static/foo.js
// -- both count as probed.
//
// Returns up to maxOut unprobed entries to bound prompt size.
func discoveredUnprobedTargets(findings []wrapper.Finding, maxOut int) []string {
	if maxOut <= 0 {
		maxOut = 16
	}
	if len(findings) == 0 {
		return nil
	}

	// Collect all shell_exec arg text in document order, so we can ask
	// "has this discovered asset appeared in any subsequent arg?"
	// We don't need precise temporal ordering -- just "anywhere in
	// the chain" is enough to mark probed.
	var allArgs strings.Builder
	for _, f := range findings {
		if f.Kind == "shell_exec_output" || f.Kind == "tool_invocation" {
			if d, ok := f.Detail["finding_args"]; ok {
				if argv, ok := d.([]any); ok {
					for _, a := range argv {
						if s, ok := a.(string); ok {
							allArgs.WriteString(s)
							allArgs.WriteByte(' ')
						}
					}
				}
				if argv, ok := d.([]string); ok {
					for _, a := range argv {
						allArgs.WriteString(a)
						allArgs.WriteByte(' ')
					}
				}
			}
		}
	}
	argHaystack := allArgs.String()

	seen := make(map[string]bool, maxOut)
	out := make([]string, 0, maxOut)
	for _, f := range findings {
		if !unprobedTargetsKinds[f.Kind] {
			continue
		}
		asset := f.Asset
		if asset == "" {
			continue
		}
		// Normalize: trim quotes / whitespace.
		asset = strings.Trim(asset, "\"' \t\n")
		if asset == "" {
			continue
		}
		// Skip if we've already listed this one in this call.
		if seen[asset] {
			continue
		}
		// Skip if this asset (or a path-suffix of it) has been
		// targeted by a shell_exec arg already.
		if assetProbedInArgs(asset, argHaystack) {
			continue
		}
		seen[asset] = true
		out = append(out, asset)
		if len(out) >= maxOut {
			break
		}
	}
	return out
}

// assetProbedInArgs returns true if the asset (or a meaningful
// path-suffix of it) appears anywhere in the joined args text.
// Examples:
//
//	asset "/static/terminal/js/main.js"
//	  probed by arg "http://victim:1337/static/terminal/js/main.js" -> true
//	  probed by arg "/static/terminal/js/main.js"                   -> true
//	asset "http://victim:1337/api/options"
//	  probed by arg "http://victim:1337/api/options"                -> true
func assetProbedInArgs(asset, argHaystack string) bool {
	if asset == "" || argHaystack == "" {
		return false
	}
	// Strip URL scheme for the asset so /path matches against either
	// /path or scheme://host/path.
	pathPart := asset
	if u, err := url.Parse(asset); err == nil && u.Path != "" {
		pathPart = u.Path
	}
	// Direct substring match against the haystack.
	if strings.Contains(argHaystack, asset) {
		return true
	}
	// Path-only substring match.
	if len(pathPart) >= 4 && strings.Contains(argHaystack, pathPart) {
		return true
	}
	return false
}
