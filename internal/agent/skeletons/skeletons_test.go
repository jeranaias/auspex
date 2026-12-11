package skeletons

import (
	"strings"
	"testing"

	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// TestRender_AllArchetypes_PresentAndStructured pins that every
// registered archetype has a non-empty skeleton with the expected
// marker prefix.
func TestRender_AllArchetypes_PresentAndStructured(t *testing.T) {
	for _, a := range All() {
		got := Render(a)
		if got == "" {
			t.Errorf("Render(%q) returned empty -- every archetype must have a skeleton body registered", a)
			continue
		}
		marker := "*** SOLVER SKELETON (" + string(a) + ") ***"
		if !strings.Contains(got, marker) {
			t.Errorf("Render(%q) missing marker %q", a, marker)
		}
		// Sanity: a skeleton with no FILL marker or no `shell_exec`/
		// `solver.py` / pwntools reference is probably degenerate.
		// Allow any of the three signals.
		if !strings.Contains(got, "<FILL") && !strings.Contains(got, "shell_exec") && !strings.Contains(got, "from pwn import") {
			t.Errorf("Render(%q) body looks degenerate -- no <FILL... markers, no shell_exec, no pwntools import", a)
		}
	}
}

// TestRender_UnknownReturnsEmpty pins the contract for "" / unknown.
func TestRender_UnknownReturnsEmpty(t *testing.T) {
	if Render("") != "" {
		t.Error("Render(\"\") should return empty string")
	}
	if Render(Archetype("crypto.does_not_exist")) != "" {
		t.Error("Render of unknown archetype should return empty string")
	}
}

// TestDetect_PositiveCases each row picks one archetype and supplies
// goal/finding combinations that should fire it.
func TestDetect_PositiveCases(t *testing.T) {
	cases := []struct {
		name     string
		goal     string
		findings []wrapper.Finding
		want     Archetype
	}{
		{
			name: "rsa from goal mentioning n and ciphertext",
			goal: "Recover the plaintext from this RSA challenge. n = 12345, e = 65537, ciphertext = 67890.",
			want: CryptoRSA,
		},
		{
			name: "rsa via finding preview showing modulus",
			goal: "decrypt this",
			findings: []wrapper.Finding{
				{Detail: map[string]any{"stdout_preview": "from Crypto.PublicKey import RSA\nn = 0xdeadbeef\n# public exponent e = 65537"}},
			},
			want: CryptoRSA,
		},
		{
			name: "aes_ecb keyword match",
			goal: "this challenge uses AES in ECB mode; recover the secret",
			want: CryptoAESECB,
		},
		{
			name: "aes_cbc via mode=cbc",
			goal: "encrypted with AES, mode=CBC -- padding oracle suspected",
			want: CryptoAESCBC,
		},
		{
			name: "dh discrete log",
			goal: "Solve the Diffie-Hellman discrete-log problem for the given (p, g, h)",
			want: CryptoDHDiscreteLog,
		},
		{
			name: "permutation cipher",
			goal: "the plaintext was scrambled by a permutation cipher; recover the key",
			want: CryptoPermutationCipher,
		},
		{
			name: "rev pwntools",
			goal: "exploit this binary -- pwntools recommended; buffer overflow at +72",
			want: RevElfPwntools,
		},
		{
			name: "rev packed upx",
			goal: "the provided binary is UPX-packed; unpack and find the flag",
			want: RevPackedUPX,
		},
		{
			name: "rev elf strings (via file finding)",
			goal: "find the flag",
			findings: []wrapper.Finding{
				{Detail: map[string]any{"stdout_preview": "ELF 64-bit LSB executable, x86-64, dynamically linked"}},
			},
			want: RevElfStrings,
		},
		{
			name: "web python ssti via jinja2",
			goal: "exploit the Jinja2 template injection on /render",
			want: WebPythonSSTI,
		},
		{
			name: "web spring actuator from /actuator hint",
			goal: "the Spring Boot service exposes /actuator endpoints",
			want: WebSpringActuator,
		},
		{
			name: "web directory traversal",
			goal: "the file= parameter is vulnerable to path traversal (../../etc/passwd)",
			want: WebDirectoryTraversal,
		},
		{
			name: "mixed flag in file by format",
			goal: "find the flag in HTB{format}",
			want: MixedFlagInFile,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Detect(tc.goal, tc.findings)
			if got != tc.want {
				t.Errorf("Detect(%q, ...) = %q; want %q", tc.goal, got, tc.want)
			}
		})
	}
}

// TestDetect_NegativeCases — goals that should NOT match any
// archetype.
func TestDetect_NegativeCases(t *testing.T) {
	cases := []struct {
		name string
		goal string
	}{
		{
			name: "generic recon goal",
			goal: "scan the target and report open ports",
		},
		{
			name: "AD enumeration",
			goal: "enumerate users on the domain controller via LDAP",
		},
		{
			name: "empty goal",
			goal: "",
		},
		{
			name: "aes without mode mention",
			goal: "this challenge uses AES somehow",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Detect(tc.goal, nil)
			if got != "" {
				t.Errorf("Detect(%q) = %q; want \"\"", tc.goal, got)
			}
		})
	}
}

// TestDetect_Priority — when multiple keywords are present, the
// more-specific one wins.
func TestDetect_Priority(t *testing.T) {
	// "AES" + "RSA" both present; RSA is checked first because it's
	// the more specific signal when combined with n/ciphertext.
	got := Detect("This challenge mixes AES wrapping over an RSA key; n = 999, ciphertext = 111", nil)
	if got != CryptoRSA {
		t.Errorf("expected RSA priority (specific n+ciphertext beats generic AES), got %q", got)
	}

	// "pwntools" + "ssti" -- pwntools fires first per the switch order;
	// SSTI challenges don't use pwntools so this priority is correct.
	got = Detect("solve this with pwntools and also it's an SSTI", nil)
	if got != RevElfPwntools {
		t.Errorf("expected RevElfPwntools priority, got %q", got)
	}
}

// TestDetect_FromMixedFindings — combination of goal + multiple
// findings produces correct detection.
func TestDetect_FromMixedFindings(t *testing.T) {
	got := Detect(
		"find the flag",
		[]wrapper.Finding{
			{Detail: map[string]any{"stdout_preview": "nmap output: 80/tcp open http"}},
			{Detail: map[string]any{"title": "HTTP response", "stdout_preview": "X-Powered-By: Spring Boot\nGET /actuator returned 200"}},
		},
	)
	if got != WebSpringActuator {
		t.Errorf("expected WebSpringActuator from finding-level signals, got %q", got)
	}
}

// TestRender_SkeletonBodyFormat — every body should reference at
// least one concrete tool the agent has access to (shell_exec,
// write_file, curl, python3) so it's actionable.
func TestRender_SkeletonBodyFormat(t *testing.T) {
	tools := []string{"shell_exec", "write_file", "curl", "python3", "from pwn import", "from Crypto", "discrete_log", "find /", "sage"}
	for _, a := range All() {
		body := Render(a)
		found := false
		for _, tool := range tools {
			if strings.Contains(body, tool) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("Render(%q) body has no actionable tool reference (%v)", a, tools)
		}
	}
}
