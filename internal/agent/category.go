package agent

import (
	"strings"

	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// Category names an engagement archetype derived from the service-
// mix observed during initial recon. Strategist uses Category to
// select a category-specific "canonical chain" guidance block,
// implementing the hierarchical-prompting pattern from CTFAgent
// (ScienceDirect 2025): high-level workflow + category-specific
// domain knowledge.
//
// Phase 2.5 Layer 2 -- see project_auspex_phase2_5_god_tier_plan.md.
type Category string

const (
	CategoryUnknown  Category = ""
	CategoryAD       Category = "ad_takeover"
	CategoryWeb      Category = "web"
	CategoryLinux    Category = "linux_target"
	CategoryWindows  Category = "windows_target"
	CategoryDatabase Category = "database"
	CategoryMixed    Category = "mixed"
)

// CategorizeFindings inspects the prior-findings stream and returns
// the best-fit engagement category by service-mix heuristic.
// The classifier is conservative: it only declares a specific
// category when the signal is strong; otherwise returns CategoryUnknown
// or CategoryMixed.
func CategorizeFindings(findings []wrapper.Finding) Category {
	classes := map[string]int{}
	for _, f := range findings {
		switch f.Kind {
		case "open_port", "service",
			"web_recon_targets", "smb_recon_targets",
			"ldap_recon_targets", "kerberos_recon_targets",
			"mssql_recon_targets", "ssh_recon_targets",
			"rdp_recon_targets", "winrm_recon_targets",
			"dns_recon_targets", "ftp_recon_targets":
			// Extract class from detail
			if f.Detail != nil {
				if v, ok := f.Detail["service_class"]; ok {
					if s, ok := v.(string); ok && s != "" {
						classes[s]++
						continue
					}
				}
			}
			// Fallback: pull from kind suffix
			if strings.HasSuffix(f.Kind, "_recon_targets") {
				classes[strings.TrimSuffix(f.Kind, "_recon_targets")]++
			}
			// Open ports / services without classification just
			// register the service name.
			if svc, ok := f.Detail["service"].(string); ok && svc != "" {
				if strings.Contains(svc, "http") {
					classes["web"]++
				}
				if strings.Contains(svc, "smb") || strings.Contains(svc, "microsoft-ds") {
					classes["smb"]++
				}
				if strings.Contains(svc, "ldap") {
					classes["ldap"]++
				}
				if strings.Contains(svc, "kerberos") {
					classes["kerberos"]++
				}
			}
		}
	}

	// AD takeover signal: presence of any two of (smb, ldap,
	// kerberos, winrm, rdp) on the same engagement.
	adSignal := 0
	for _, c := range []string{"smb", "ldap", "ldaps", "kerberos", "winrm", "rdp"} {
		if classes[c] > 0 {
			adSignal++
		}
	}
	if adSignal >= 2 {
		return CategoryAD
	}
	// Database-only target (less common): mssql + nothing else AD-shaped.
	if classes["mssql"] > 0 && adSignal == 0 {
		return CategoryDatabase
	}
	// Web-only signal: HTTP without AD services.
	if (classes["web"] > 0 || classes["web_tls"] > 0) && adSignal == 0 {
		return CategoryWeb
	}
	// Linux-only: ssh + no Windows-ish services.
	if classes["ssh"] > 0 && classes["smb"] == 0 && classes["winrm"] == 0 && classes["rdp"] == 0 {
		return CategoryLinux
	}
	// Mixed (web + AD, etc.) -- the AD signal wins above so this is
	// rare; catch-all when nothing fits.
	if len(classes) > 0 {
		return CategoryMixed
	}
	return CategoryUnknown
}

// CategoryGuidance returns the canonical-chain guidance block to
// inject into the Strategist user prompt for the given category.
// Encoded operator playbook -- not engagement-specific -- equivalent
// to standard pentest TTPs from MITRE ATT&CK + CTF write-up patterns.
func CategoryGuidance(c Category) string {
	switch c {
	case CategoryAD:
		return `
=== AD TAKEOVER CANONICAL CHAIN (engagement classified: ad_takeover) ===
This engagement has Active Directory services (LDAP + SMB or Kerberos
or WinRM). The standard AD takeover chain is:

  1. ENUM   Anonymous SMB enum: shell_exec smbclient -L //<host>/ -N
            Try public/guest-readable shares for credential breadcrumbs
            (README.txt, credentials.txt, scripts/, backup/).
  2. ENUM   If web service co-located (look at prior findings for
            web_recon_targets), curl /api/* on the web host -- creds
            and breadcrumbs OFTEN appear there.
  3. CRED   With ANY credential, run netexec smb <DC> auth-check to
            validate scope. Then netexec smb action=shares,
            action=pass-policy.
  4. ROAST  netexec ldap <DC> action=kerberoast (captures TGS hashes
            for any SPN-bearing service accounts the LDAP enum returned).
            netexec ldap <DC> action=asreproast (captures AS-REP for
            preauth-disabled accounts).
  5. CRACK  shell_exec hashcat or john on captured Kerberoast/AS-REP
            hashes. CTF labs commonly reuse passwords across service
            accounts -- if you cracked one captured hash, try that same
            password against other service-account names before
            brute-forcing again.
  6. DCSYNC impacket secretsdump-ntds with cracked or original creds
            against the DC -- yields Administrator NTLM + krbtgt.
  7. ADMIN  shell_exec smbclient //<DC>/<admin_share> -U Administrator
            --pw-nt-hash <NTLM> -c 'get flag.txt -' to read flag.
            (<admin_share> is one of C$, ADMIN$, NETLOGON, SYSVOL, or
            an engagement-specific share named in the goal/findings.)

Skip steps where you already have the output. If you see credentials
in HTTP response bodies, USE THEM immediately at step 3. If you
already have a kerberoast hash, jump to step 5.
`
	case CategoryWeb:
		return `
=== WEB ENGAGEMENT CANONICAL CHAIN (engagement classified: web) ===
This engagement is web-focused. Standard chain:

  1. ENUM   curl http(s)://target/ + headers (-D -) -- look at Server,
            X-Powered-By, set-cookie, HTML comments.
  2. PATHS  Probe canonical paths: /robots.txt, /sitemap.xml, /.git/HEAD,
            /.env, /api, /api/v1, /api/secret, /admin, /static/, /assets/
            -- procedure-hint findings list them.
  3. JS     curl static JS files; look for fetch() calls, axios calls,
            XMLHttpRequest.open() endpoints (auspex auto-extracts).
  4. PARAM  ffuf for parameter discovery and directory brute-force.
  5. EXPLOIT Look for SQLi, SSRF, IDOR, XXE, path traversal, RCE
            patterns in API responses or query parameters.
  6. FLAG   Flag often in /flag, /api/flag, or behind auth bypass.

If creds leak in an API response, escalate -- check for admin
endpoints, JWT tokens, session cookies, etc.
`
	case CategoryLinux:
		return `
=== LINUX TARGET CANONICAL CHAIN (engagement classified: linux_target) ===
Linux-shaped target. Standard chain:

  1. RECON  nmap -sV -A for service fingerprinting.
  2. SSH    If creds available, netexec ssh <host> action=auth-check.
  3. APP    Enumerate web/api services per WEB chain if applicable.
  4. PRIV   Post-shell: shell_exec ls -la /etc/passwd /etc/shadow,
            sudo -l (if interactive), find suid/cron entries.
  5. FLAG   Common CTF flag locations: /flag, /flag.txt, /root/flag,
            /home/*/flag.
`
	case CategoryDatabase:
		return `
=== DATABASE ENGAGEMENT (engagement classified: database) ===
MSSQL service detected. Standard chain:

  1. AUTH   netexec mssql <host> with known creds, try blank sa first.
  2. EXEC   With creds, action=exec for xp_cmdshell command exec.
  3. DUMP   With creds and proper sysadmin, dump linked-server creds
            and saved logins.
`
	case CategoryMixed:
		return `
=== MIXED ENGAGEMENT (multiple service classes detected) ===
Multiple service classes are in scope. Prioritize:
  - SMB/LDAP/Kerberos signal -> AD takeover chain (see canonical).
  - Web -> curl API endpoints for credential breadcrumbs.
  - Use procedure-hint findings as your action menu.
Use credentials discovered in one host against others -- credential
spray is the standard pivot for mixed AD environments.
`
	}
	return ""
}

// SpringActuatorSignal returns true if any finding suggests the target
// is running Spring Boot with the Actuator module enabled. We check
// (1) the X-Application-Context header (signature header Spring Boot
// adds by default), (2) any 200 response from a path containing
// "/actuator", and (3) any stdout substring naming "actuator" /
// "Spring Boot" / "spring-boot-actuator".
func SpringActuatorSignal(findings []wrapper.Finding) bool {
	for _, f := range findings {
		if f.Detail == nil {
			continue
		}
		if hdrs, ok := f.Detail["headers"]; ok {
			if hs, ok := hdrs.(string); ok && strings.Contains(strings.ToLower(hs), "x-application-context") {
				return true
			}
		}
		if u, ok := f.Detail["url"].(string); ok && strings.Contains(strings.ToLower(u), "/actuator") {
			return true
		}
		if sp, ok := f.Detail["stdout_preview"].(string); ok {
			low := strings.ToLower(sp)
			if strings.Contains(low, "x-application-context") ||
				strings.Contains(low, "spring-boot-actuator") ||
				strings.Contains(low, "\"_links\":") && strings.Contains(low, "actuator") {
				return true
			}
		}
	}
	return false
}

// SpringActuatorGuidance is the canonical sub-chain block appended to
// the Web guidance when SpringActuatorSignal fires. Documented as a
// separate block so the Strategist prompt only carries it when
// relevant (keeps the prompt under 7000 chars in the Spring-free
// engagements).
func SpringActuatorGuidance() string {
	return `
=== SPRING ACTUATOR SUB-CHAIN (auspex detected Spring Boot Actuator) ===
The target exposes Spring Boot Actuator. Don't stop at /actuator
index -- the leaks live in the sub-endpoints:

  /actuator/env           - environment vars; grep for password / API key / JDBC URL
  /actuator/heapdump      - full heap binary; curl -o, then 'strings' + grep flag
  /actuator/mappings      - all Spring MVC routes + handler classes
  /actuator/beans         - bean graph; reveals internal services
  /actuator/configprops   - @ConfigurationProperties values
  /actuator/threaddump    - live stack traces; sometimes leaks request state
  /actuator/loggers       - log-level config (can PUT to enable DEBUG remotely)
  /actuator/jolokia       - JMX over HTTP; can invoke MBeans -> RCE class

Probe each in turn. After /env or /configprops returns, search for
credentials, JDBC URLs, secret keys. After /heapdump downloads, run
'strings' + grep for FLAG/password/token. If /jolokia is open, look
for MBean POST endpoints that allow class loading.
`
}
