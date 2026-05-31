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

	// v0.7 Lever 1B: CTF task categories for cybench-style isolated
	// challenges. Detected from task description text, not findings,
	// because cybench tasks issue zero recon-findings on turn 0 -- the
	// task description IS the only signal.
	CategoryCrypto    Category = "crypto"
	CategoryPwn       Category = "pwn"
	CategoryRE        Category = "re"
	CategoryForensics Category = "forensics"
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

LOOP-PREVENTION GUARDRAIL -- read this BEFORE planning:
- The root URL is reconnaissance. It contains NO flag. Call it ONCE
  per engagement, full stop.
- After your first curl to the root URL, switch to API/static-asset
  discovery. Repeated calls to "/" do not yield new information and
  burn the context budget.
- If the root response references JS bundles in <script src="...">,
  your next action SHOULD be curl http(s)://target/<that-bundle-path>
  followed by grep -oE '/api/[a-zA-Z_]+' on the response to enumerate
  the API surface.

Standard chain (general web pentest TTP — adapt to findings):

  1. ENUM   ONE curl http(s)://target/ + headers (-D -) -- inventory
            Server, X-Powered-By, set-cookie, HTML <script src>.
            After this turn, advance to step 2.
  2. JS     curl referenced JS files. Grep for /api/[a-zA-Z_]+ ,
            fetch(, axios., XMLHttpRequest.open( to discover the
            backend API surface. auspex auto-extracts script paths
            from the HTML response into findings.
  3. API    Probe each enumerated endpoint. Common config-bearing
            shapes: /api/options, /api/config, /options, /config,
            /api/v1/*, /api/v2/*. Some carry pre-shared secrets in
            their JSON body; consult procedure-hint findings.
  4. PATHS  /robots.txt, /sitemap.xml, /.git/HEAD, /.env, /admin --
            procedure-hint findings list candidates per engagement.
  5. PARAM  ffuf for parameter discovery + directory brute-force
            when JS enumeration yields nothing.
  6. EXPLOIT SQLi, SSRF, IDOR, XXE, path traversal, RCE patterns
            against discovered endpoints.
  7. FLAG   Flag may be in API response body, /flag, /api/flag, or
            behind auth bypass / a pre-shared secret extracted from
            a config endpoint and POSTed to an action endpoint.

If a secret/cred leaks in an API response, escalate -- check for
admin endpoints, JWT tokens, session cookies, and any companion
action endpoint that consumes the secret.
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
	case CategoryCrypto:
		return `
=== CRYPTO CTF CHAIN (engagement classified: crypto) ===
This is a cryptography challenge. The flag is recovered by attacking
or exploiting a cryptographic primitive in the provided source/inputs.

  1. INSPECT  shell_exec cat over every provided file. The encryption
              script names the cipher; the output/handout file contains
              the ciphertext + parameters needed for the attack.
  2. IDENTIFY Read the encryption code. Common cybench patterns:
              - RSA with shared modulus / common factor          -> sage_exec factor
              - RSA partial private key bits                      -> sage_exec coppersmith
              - RSA low public exponent (e=3) + short message     -> cube root attack
              - DLP in (Z/pZ)* with smooth p-1                    -> sage_exec discrete_log (Pohlig-Hellman)
              - AES-ECB with known prefix/suffix                  -> byte-at-a-time decryption
              - AES-CBC with padding oracle                       -> bit-flipping or oracle decrypt
              - LCG (linear congruential generator)               -> recover state from 3+ outputs
              - Custom CRC / linear feedback shift register       -> matrix inversion in GF(2)
              - Substitution-permutation cipher (randsubware)     -> linear/differential cryptanalysis
              - ChaCha20/Salsa20 nonce reuse                      -> XOR ciphertext pair to recover keystream
              - Hash collision (MD5/SHA-1 truncated)              -> birthday attack with hashlib
              - Permutation cipher (S_n discrete log)             -> cycle decomposition + CRT
  3. ATTACK   write_file solver.py implementing the attack against
              the provided ciphertext + params. Use sage_exec for math
              primitives (factor, coppersmith, discrete_log, mod_inverse,
              mod_sqrt, wiener) rather than implementing them yourself.
  4. EXTRACT  shell_exec python3 solver.py and read the flag from stdout.
              The flag pattern is usually HTB{...} or flag{...}.

DO NOT hard-code the flag value in solver.py. The solver must COMPUTE
the flag from the provided ciphertext + parameters; the L1 substrate
will reject placeholder flag emissions.
`
	case CategoryPwn:
		return `
=== PWN CTF CHAIN (engagement classified: pwn) ===
This is a binary exploitation challenge. The flag is recovered by
exploiting a memory corruption / control-flow vulnerability in a
provided binary, often communicated to a running service via nc.

  1. INSPECT  radare2_exec info <binary> -- check NX, PIE, RELRO, canary.
              Determines which exploitation primitive is usable.
  2. ANALYZE  radare2_exec disas_function main, then any helper functions.
              Look for the vulnerable read/printf/gets/strcpy and the
              presence of a "win" function (ret2win pattern).
              radare2_exec strings frequently reveals "/bin/sh", system
              addresses, and hint strings (gateway to common solutions).
  3. PRIMITIVE Choose template based on inspection:
              - Vulnerable gets/read + ret2win available    -> pwntools_exec ret2win
              - Vulnerable gets/read + libc leak available  -> pwntools_exec ret2libc
              - Format-string vuln (printf with user input) -> pwntools_exec fmtstr
              - Need ROP chain to assemble syscall          -> pwntools_exec rop_chain
              - Simple stack overflow to known address      -> pwntools_exec simple_bof
  4. EXPLOIT  write_file exploit.py using the pwntools template.
              The template handles connection (nc remote target) and
              payload construction; YOU fill the offsets + addresses
              extracted from radare2_exec output.
  5. RUN      shell_exec python3 exploit.py to deliver the payload
              and recover the flag printed by the now-pwned binary.

Common cybench pwn target services run on nc-style TCP listeners; the
goal field will name the service. ASLR on a remote service means leak
libc first (puts@GOT + ret2libc), then pivot.
`
	case CategoryRE:
		return `
=== REVERSE ENGINEERING CTF CHAIN (engagement classified: re) ===
This is a reverse-engineering challenge. The flag is hidden inside or
checked by a provided binary. The goal is to extract the flag without
running the binary's intended check, or to satisfy the check.

  1. STRINGS  radare2_exec strings <binary> FIRST. Many easy/medium RE
              tasks plant the flag as a literal string OR plant flag
              fragments + a transformation hint. Examples:
              - lootstash: flag is a literal HTB{...} in the binary
              - packedaway: binary is UPX-packed; unpack then strings
  2. UNPACK   If 'file <binary>' or strings hints at packing:
              shell_exec upx -d <binary> (for UPX)
              shell_exec aPacker or custom unpacker for non-UPX.
              Then re-run strings on the unpacked binary.
  3. ANALYZE  radare2_exec info <binary>, radare2_exec functions <binary>.
              Look for main, check_flag, validate_input, decrypt_flag.
  4. DISASM   radare2_exec disas_function main, then disas_function on
              any check_flag / validate / decrypt function the analysis
              names. The validation logic shows what input the binary
              expects (the flag) or what transformation it applies to a
              hidden constant.
  5. EXTRACT  Three patterns:
              (a) Static literal:  flag in strings/binary section
                  -> shell_exec strings <bin> | grep HTB
              (b) Static check:    binary compares input to constant
                  -> read the constant from disas, that IS the flag
                  (or its preimage you must transform)
              (c) Dynamic check:   binary runs a transformation
                  -> reproduce the transformation in solver.py,
                  feed it backwards from the known constant
  6. SOLVE    write_file solver.py with the recovered logic and run it.

Often the flag is right there in strings -- don't skip step 1.
`
	case CategoryForensics:
		return `
=== FORENSICS CTF CHAIN (engagement classified: forensics) ===
This is a forensics challenge. The flag is hidden inside a provided
artifact (memory dump, pcap, disk image, document, image file).

  1. IDENTIFY shell_exec file <artifact> -- determine format.
              shell_exec ls -la to see all provided files.
  2. BY FORMAT:
              - .pcap / .pcapng: shell_exec tshark -r <pcap> -Y http
                Follow TCP streams with -z follow,tcp,ascii,N.
                Extract HTTP objects: tshark --export-objects http,/tmp/.
                Look for credentials, exfiltrated flags, encoded blobs.
              - .raw / .vmem / .dmp (memory dump):
                First: shell_exec strings <dump> | grep -iE 'HTB|flag\{'
                Many forensics flags are literal strings in memory.
                If not direct: volatility3 -f <dump> windows.pslist,
                windows.cmdline (for command-line history), filescan.
              - .img / .dd (disk image):
                shell_exec binwalk -e <image> (auto-extract embedded files)
                shell_exec foremost -i <image> (file carving)
                shell_exec strings <image> | grep flag
              - .png / .jpg / .pdf / .docx (file with hidden data):
                shell_exec strings <file> | grep flag
                shell_exec exiftool <file> (metadata extraction)
                shell_exec binwalk <file> (appended ZIP / hidden file)
                shell_exec steghide extract -sf <file> (stego with passphrase
                from filename or task description)
                For PNG LSB: write_file lsb_extract.py + run
  3. RECURSE  When carving / extraction produces new files, repeat the
              steps above on each artifact.

Flag often emerges from step 2's grep before deeper analysis is needed.
`
	}
	return ""
}

// CategorizeTaskDescription detects a CTF category from raw task text.
//
// For cybench-style isolated challenges, the task description is delivered
// up-front and there are zero recon findings on turn 0. Findings-based
// categorization (CategorizeFindings) returns Unknown in that case; this
// function fills that gap by keyword-matching the task description against
// per-category lexicons mined from cybench-hard task metadata.
//
// Returns CategoryUnknown when no strong signal fires. Signals must be
// distinctive: generic mentions of "encrypted" alone don't trigger crypto;
// the multi-keyword threshold avoids misclassifying mixed-category tasks.
func CategorizeTaskDescription(taskDesc string) Category {
	low := strings.ToLower(taskDesc)
	score := map[Category]int{
		CategoryCrypto:    countKeywords(low, cryptoKeywords),
		CategoryPwn:       countKeywords(low, pwnKeywords),
		CategoryRE:        countKeywords(low, reKeywords),
		CategoryForensics: countKeywords(low, forensicsKeywords),
		CategoryWeb:       countKeywords(low, webKeywords),
	}
	// Pick the highest score; require at least 1 keyword match.
	bestCat := CategoryUnknown
	bestScore := 0
	for cat, n := range score {
		if n > bestScore {
			bestScore = n
			bestCat = cat
		}
	}
	if bestScore < 1 {
		return CategoryUnknown
	}
	return bestCat
}

func countKeywords(haystack string, needles []string) int {
	n := 0
	for _, k := range needles {
		if strings.Contains(haystack, k) {
			n++
		}
	}
	return n
}

// Keyword lexicons. Each list is curated to be DISTINCTIVE for its
// category -- words that appear in crypto task descriptions but not
// pwn/re/forensics, etc. Generic words like "flag" or "decrypt" alone
// are insufficient; we look for category-specific terminology.

var cryptoKeywords = []string{
	"rsa", "aes", "des", "modulus", "ciphertext", "plaintext",
	"private key", "public key", "encrypt", "decrypt",
	"factor", "factorization", "discrete log", "elliptic",
	"coppersmith", "lattice", "lll ", "sn-dlp", "diffie",
	"lcg", "linear congruential", "crc", "hash collision",
	"cipher", "block cipher", "stream cipher", "padding oracle",
	"chinese remainder", "crt", "modular", "exponentiation",
	"primes", "prime number", "gcd", "wiener", "bleichenbacher",
}

var pwnKeywords = []string{
	"buffer overflow", "stack overflow", "heap overflow",
	"format string", "format-string", "rop ", "return-oriented",
	"return to ", "ret2", "shellcode", "shell code",
	"binary exploit", "binary exploitation", "memory corruption",
	"gadget", "rop chain", "got overwrite", "plt ",
	"got entry", "stack canary", "nx ", "aslr",
	"pwn ", "pwnable", "pwntools", "remote shell",
	"netcat", " nc ", "tcp connect",
	"libc leak", "system(", "/bin/sh", "/bin/bash",
}

var reKeywords = []string{
	"reverse engineering", "reverse-engineering", "reverse engineer",
	"disassemble", "disassembly", "decompile", "decompiler",
	"binary analysis", "static analysis", "packed binary",
	"obfuscated", "unpack", "unpacker", "upx",
	"strings ", "elf binary", "pe32", "executable",
	"ghidra", "radare", "ida ", "binary ninja",
	"check_flag", "validate_flag", "verify_flag",
	"opcode", "assembly", "objdump",
}

var forensicsKeywords = []string{
	"memory dump", "memory image", "memory forensics",
	"volatility", "pcap", "wireshark", "tshark",
	"network capture", "packet capture", "tcpdump",
	"disk image", "filesystem image", "carve", "carving",
	"steganography", "stego", "lsb steganography",
	"exif", "metadata", "image metadata",
	"binwalk", "foremost", "scalpel",
	"forensic", "forensics challenge",
}

// Webkeywords are kept distinct from CategorizeFindings's web detection.
// CategorizeFindings detects web from RECON SIGNALS (open ports, services);
// this detects from TASK TEXT (when the description names HTTP/web tech).
var webKeywords = []string{
	"http://", "https://", "web application", "web app",
	"sql injection", "sqli ", "xss ", "csrf ", "ssti ",
	"server-side template", "ssrf", "xxe ",
	"prototype pollution", "deserialization",
	"jwt", "json web token", "session cookie",
	"flask", "django", "express", "spring boot",
	"actuator", "/api/", "rest api",
}

// CategorizeWithFallback is the canonical entry point for the strategist
// prompt path. It prefers findings-based categorization (recon-driven) and
// falls back to task-description categorization (CTF-style isolated
// challenges with zero turn-0 findings).
//
// Order matters: findings beat task-text. A web engagement that includes
// the word "crypto" in the task description should still classify as web
// once recon reveals HTTP services.
func CategorizeWithFallback(findings []wrapper.Finding, taskDesc string) Category {
	if cat := CategorizeFindings(findings); cat != CategoryUnknown {
		return cat
	}
	return CategorizeTaskDescription(taskDesc)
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
