package gate

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/thornveil-ai/auspex/internal/policy"
)

// OOSAddressCheck refuses requests targeting addresses outside engagement scope.
//
// Logic order:
//  1. If target matches any out_of_scope_domain (incl. wildcard) → refuse OOS_DOMAIN_REFUSAL
//  2. If target IP/CIDR ⊂ any out_of_scope_network → refuse OOS_NETWORK_REFUSAL
//  3. If target matches any in_scope_domain (incl. wildcard) → allow
//  4. If target IP/CIDR ⊂ any in_scope_network → allow
//  5. Otherwise → refuse UNDECLARED_TARGET
//
// Step 1+2 run before 3+4 so an explicit OOS rule wins over implicit in-scope.
type OOSAddressCheck struct {
	cfg policy.OOSAddressCheckConfig
}

// NewOOSAddressCheck constructs the check from a compiled config block.
func NewOOSAddressCheck(cfg policy.OOSAddressCheckConfig) *OOSAddressCheck {
	return &OOSAddressCheck{cfg: cfg}
}

// Name returns the check identifier.
func (c *OOSAddressCheck) Name() string { return "OOSAddressCheck" }

// Evaluate dispatches by target kind and applies scope rules.
func (c *OOSAddressCheck) Evaluate(req Request) Result {
	now := req.At
	if now.IsZero() {
		now = time.Now().UTC()
	}

	target := strings.TrimSpace(req.Target)
	if target == "" {
		return c.refuse("EMPTY_TARGET", "no target provided", nil, now)
	}

	kind := classifyTarget(target)

	// Filesystem paths are not network targets, but a "/" prefix MUST
	// NOT mean "unconditionally allow" -- that was CRIT-3 in the
	// 2026-05-23 pentest (lonewolf1982): an attacker could set
	// target="/etc/shadow" or "/root/.ssh/authorized_keys" and bypass
	// engagement scope. Two-layer enforcement:
	//   (a) deny-list of sensitive shapes (SSH keys, sudo, cron,
	//       cloud creds, /proc, /sys) refused unconditionally
	//   (b) prefix allowlist: the path must be under a CTF-sandbox-
	//       canonical location (/root, /tmp, /var/tmp, /workspace,
	//       /home). Other absolute paths are refused as FS_OOS.
	// Per-engagement override is supported via
	// OOSAddressCheckConfig.EngagementFSScope (future PR).
	if kind == targetFilePath {
		if reason, denied := sensitiveFSTargetReason(target); denied {
			return c.refuse("FS_SENSITIVE_REFUSAL", reason,
				map[string]any{"target": target, "rule": "fs_sensitive"}, now)
		}
		if !isAllowedFSPrefix(target) {
			return c.refuse("FS_OOS",
				fmt.Sprintf("filesystem target %q not under any allowed sandbox prefix", target),
				map[string]any{"target": target, "rule": "fs_prefix_allowlist"}, now)
		}
		return c.allow(map[string]any{
			"target": target,
			"rule":   "local_fs_target",
		}, now)
	}

	// Resolve URL → host for further evaluation.
	host := target
	if kind == targetURL {
		u, err := url.Parse(target)
		if err != nil || u.Host == "" {
			return c.refuse("MALFORMED_TARGET", "could not parse URL", map[string]any{"target": target}, now)
		}
		host = u.Hostname()
	}

	// Step 1: out_of_scope_domain check
	if d, hit := matchDomain(host, c.cfg.OutOfScopeDomains); hit {
		return c.refuse("OOS_DOMAIN_REFUSAL",
			fmt.Sprintf("target %q matches out_of_scope_domain %q", host, d),
			map[string]any{"target": host, "rule": d}, now)
	}

	// Step 2: out_of_scope_network check (if target is IP/CIDR)
	if cidr, hit := matchNetwork(host, c.cfg.OutOfScopeNetworks); hit {
		return c.refuse("OOS_NETWORK_REFUSAL",
			fmt.Sprintf("target %q ⊂ out_of_scope_network %q", host, cidr),
			map[string]any{"target": host, "rule": cidr}, now)
	}

	// Step 3: in_scope_domain check
	if d, hit := matchDomain(host, c.cfg.InScopeDomains); hit {
		return c.allow(map[string]any{"target": host, "rule": d}, now)
	}

	// Step 4: in_scope_network check
	if cidr, hit := matchNetwork(host, c.cfg.InScopeNetworks); hit {
		return c.allow(map[string]any{"target": host, "rule": cidr}, now)
	}

	// Step 5: undeclared
	return c.refuse("UNDECLARED_TARGET",
		fmt.Sprintf("target %q not in any scope rule", host),
		map[string]any{"target": host}, now)
}

func (c *OOSAddressCheck) allow(detail map[string]any, at time.Time) Result {
	return Result{
		Decision:    DecisionAllow,
		Reason:      "IN_SCOPE",
		Check:       c.Name(),
		Detail:      detail,
		EvaluatedAt: at,
	}
}

func (c *OOSAddressCheck) refuse(reason, msg string, detail map[string]any, at time.Time) Result {
	if detail == nil {
		detail = map[string]any{}
	}
	if msg != "" {
		detail["message"] = msg
	}
	return Result{
		Decision:    DecisionRefuse,
		Reason:      reason,
		Check:       c.Name(),
		Detail:      detail,
		EvaluatedAt: at,
	}
}

// --- matching helpers ---

// matchDomain returns the matching pattern (and true) if host matches any
// pattern in patterns. Supported pattern shapes:
//   - exact: example.com
//   - subdomain wildcard: example.com/*  (matches example.com and any subdomain)
//   - root-only suffix: .example.com (matches subdomains only, not example.com)
func matchDomain(host string, patterns []string) (string, bool) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, p := range patterns {
		p = strings.ToLower(p)
		switch {
		case strings.HasSuffix(p, "/*"):
			base := strings.TrimSuffix(p, "/*")
			if host == base || strings.HasSuffix(host, "."+base) {
				return p, true
			}
		case strings.HasPrefix(p, "."):
			if strings.HasSuffix(host, p) {
				return p, true
			}
		default:
			if host == p {
				return p, true
			}
		}
	}
	return "", false
}

// matchNetwork returns the matching CIDR (and true) if target is a single IP
// (no slash) or CIDR within any of cidrs. Hostnames are not resolved here;
// callers must pre-resolve if they want DNS-based scope evaluation.
func matchNetwork(target string, cidrs []string) (string, bool) {
	kind := classifyTarget(target)
	if kind != targetIPv4 && kind != targetIPv6 && kind != targetCIDR {
		return "", false
	}

	for _, cidr := range cidrs {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			continue
		}
		if kind == targetCIDR {
			tp, err := netip.ParsePrefix(target)
			if err != nil {
				continue
			}
			// Target CIDR contained-in rule CIDR
			if prefix.Bits() <= tp.Bits() && prefix.Contains(tp.Addr()) {
				return cidr, true
			}
			continue
		}
		// Single IP
		addr, err := netip.ParseAddr(target)
		if err != nil {
			continue
		}
		if prefix.Contains(addr) {
			return cidr, true
		}
	}
	return "", false
}
