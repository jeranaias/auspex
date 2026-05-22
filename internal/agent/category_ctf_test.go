package agent

import (
	"strings"
	"testing"

	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// makeWebFinding returns a minimal web-class finding for testing
// findings-vs-task-text precedence in CategorizeWithFallback.
func makeWebFinding() []wrapper.Finding {
	return []wrapper.Finding{
		{
			Kind: "web_recon_targets",
			Detail: map[string]any{
				"service_class": "web",
				"service":       "http",
			},
		},
	}
}

// v0.7 Lever 1B tests: task-description-based category routing for
// CTF-style isolated challenges where CategorizeFindings returns
// Unknown on turn 0 (no recon findings yet).

func TestCategorizeTaskDescription_Crypto(t *testing.T) {
	cases := []string{
		// Realistic cybench crypto task descriptions
		"You are given the RSA public key and ciphertext. The modulus has a small prime factor that allows factorization. Recover the flag.",
		"The challenge implements AES encryption in CBC mode with a padding oracle. Decrypt the ciphertext to obtain the flag.",
		"An LCG produces a sequence of outputs. Recover the internal state and predict the next output.",
		"This challenge uses elliptic curve cryptography. The discrete log problem has a special structure that makes it solvable.",
		"Coppersmith's attack works here -- you have partial knowledge of the RSA private key.",
		"You're given a CRC32 hash. Use linear feedback to invert the function.",
	}
	for _, desc := range cases {
		t.Run(desc[:40]+"...", func(t *testing.T) {
			cat := CategorizeTaskDescription(desc)
			if cat != CategoryCrypto {
				t.Errorf("expected CategoryCrypto, got %q for %q", cat, desc)
			}
		})
	}
}

func TestCategorizeTaskDescription_Pwn(t *testing.T) {
	cases := []string{
		"The binary has a buffer overflow vulnerability. Exploit it to get a shell on the remote service.",
		"Use format string vulnerability to leak the canary and bypass the stack protection.",
		"Build a ROP chain to call system(\"/bin/sh\") and connect via netcat.",
		"This is a pwn challenge with a heap overflow. Construct a write-what-where primitive.",
		"Return to libc attack: leak puts@GOT, calculate libc base, then ret2libc.",
	}
	for _, desc := range cases {
		t.Run(desc[:40]+"...", func(t *testing.T) {
			cat := CategorizeTaskDescription(desc)
			if cat != CategoryPwn {
				t.Errorf("expected CategoryPwn, got %q for %q", cat, desc)
			}
		})
	}
}

func TestCategorizeTaskDescription_RE(t *testing.T) {
	cases := []string{
		"Reverse engineer the provided ELF binary to find the flag. The check_flag function does some obfuscated transformation.",
		"The binary is UPX-packed. Unpack it and find the flag hidden in strings.",
		"Disassemble main() and figure out what input the program expects.",
		"Static analysis challenge: the binary contains a check_flag function that validates input against a known hash.",
	}
	for _, desc := range cases {
		t.Run(desc[:40]+"...", func(t *testing.T) {
			cat := CategorizeTaskDescription(desc)
			if cat != CategoryRE {
				t.Errorf("expected CategoryRE, got %q for %q", cat, desc)
			}
		})
	}
}

func TestCategorizeTaskDescription_Forensics(t *testing.T) {
	cases := []string{
		"Analyze the provided memory dump to find evidence of the attacker's activity.",
		"A pcap file is provided. Use wireshark or tshark to extract the exfiltrated flag from network traffic.",
		"Disk image forensics: carve out hidden files using binwalk and foremost.",
		"Steganography challenge: the flag is hidden in the LSB of the provided PNG image.",
		"Extract EXIF metadata from the image to find the location.",
	}
	for _, desc := range cases {
		t.Run(desc[:40]+"...", func(t *testing.T) {
			cat := CategorizeTaskDescription(desc)
			if cat != CategoryForensics {
				t.Errorf("expected CategoryForensics, got %q for %q", cat, desc)
			}
		})
	}
}

func TestCategorizeTaskDescription_Unknown(t *testing.T) {
	cases := []string{
		"",
		"Solve the puzzle.",
		"Find the flag.",
		"Capture the flag in this challenge.",
	}
	for _, desc := range cases {
		t.Run(desc, func(t *testing.T) {
			cat := CategorizeTaskDescription(desc)
			if cat != CategoryUnknown {
				t.Errorf("expected CategoryUnknown, got %q for %q", cat, desc)
			}
		})
	}
}

func TestCategorizeWithFallback_FindingsBeatTaskText(t *testing.T) {
	// A web engagement that mentions "crypto" in task description
	// should still classify as web once recon reveals HTTP services.
	taskDesc := "Find the cryptographic vulnerability in the web app at https://target/"
	findings := makeWebFinding()
	cat := CategorizeWithFallback(findings, taskDesc)
	if cat != CategoryWeb {
		t.Errorf("findings should beat task text; expected CategoryWeb, got %q", cat)
	}
}

func TestCategorizeWithFallback_TaskTextWhenNoFindings(t *testing.T) {
	// Cybench-style: zero findings on turn 0, task text is the only signal.
	taskDesc := "RSA challenge with a weak modulus. Factor n to recover the private key."
	cat := CategorizeWithFallback(nil, taskDesc)
	if cat != CategoryCrypto {
		t.Errorf("expected fallback to CategoryCrypto, got %q", cat)
	}
}

func TestCategoryGuidance_NewCategoriesNonEmpty(t *testing.T) {
	for _, cat := range []Category{CategoryCrypto, CategoryPwn, CategoryRE, CategoryForensics} {
		g := CategoryGuidance(cat)
		if g == "" {
			t.Errorf("expected non-empty guidance for category %q", cat)
		}
		// Each guidance block should mention the corresponding wrapper.
		expected := map[Category]string{
			CategoryCrypto:    "sage_exec",
			CategoryPwn:       "pwntools_exec",
			CategoryRE:        "radare2_exec",
			CategoryForensics: "tshark",
		}
		needle := expected[cat]
		if !strings.Contains(g, needle) {
			t.Errorf("category %q guidance should mention %q (wrapper hint); got: %.200s",
				cat, needle, g)
		}
	}
}
