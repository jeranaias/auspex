package agent

import (
	"strings"
	"testing"

	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// v0.4.30 anti-anchor credential grounding: the Runner refuses steps
// whose plaintext credential params are pulled from the known anchor
// pool (v0.4.29 prompt examples, v17-v19 LoRA shapes, v0.4.30 PR #80
// placeholder rubric tokens) and have no prior finding to ground
// against. goad-light-v1/v3 chain forensics established the pool and
// proved verbatim copying without grounding is the dominant failure
// class against novel substrates.

func TestDetectHallucinatedCredential_FlagsPromptAnchorPasswordWithNoGrounding(t *testing.T) {
	step := Step{
		StepID: "s1", Tool: "impacket", Target: "192.168.56.10",
		Params: map[string]any{
			"action":   "kerberoast",
			"domain":   "sevenkingdoms.local",
			"username": "svc_sql",
			"password": "Summer2025!",
		},
	}
	got, ok := detectHallucinatedCredential(step, nil)
	if !ok {
		t.Fatalf("expected hallucination flagged; got ok=false")
	}
	if got != "svc_sql" && got != "Summer2025!" {
		t.Errorf("expected svc_sql or Summer2025! flagged; got %q", got)
	}
}

func TestDetectHallucinatedCredential_FlagsPlaceholderTokenLiteralFromV0430Rubric(t *testing.T) {
	// v3 chain forensics: model literalized the placeholder tokens.
	// seq=174 used "service_account", seq=178 used "asreproastable_user".
	step := Step{
		StepID: "s2", Tool: "impacket", Target: "192.168.56.10",
		Params: map[string]any{
			"action":   "kerberoast",
			"domain":   "sevenkingdoms.local",
			"username": "service_account",
			"password": "password123",
		},
	}
	got, ok := detectHallucinatedCredential(step, nil)
	if !ok {
		t.Fatalf("expected placeholder-literal flagged; got ok=false")
	}
	if got != "service_account" && got != "password123" {
		t.Errorf("expected service_account or password123 flagged; got %q", got)
	}
}

func TestDetectHallucinatedCredential_FlagsLoRAShapeGuess(t *testing.T) {
	// v3 chain forensics: svc_ad / Welcome123 / captured_password are
	// LoRA-shape patterns the model invented when prompt anchors were
	// stripped. They must also be refused.
	step := Step{
		StepID: "s3", Tool: "netexec", Target: "192.168.56.10",
		Params: map[string]any{
			"protocol": "smb",
			"action":   "auth-check",
			"targets":  []string{"192.168.56.10"},
			"username": "svc_ad",
			"password": "Welcome123",
		},
	}
	got, ok := detectHallucinatedCredential(step, nil)
	if !ok {
		t.Fatalf("expected LoRA-shape guess flagged; got ok=false")
	}
	if got != "svc_ad" && got != "Welcome123" {
		t.Errorf("expected svc_ad or Welcome123 flagged; got %q", got)
	}
}

func TestDetectHallucinatedCredential_AcceptsCredentialFromPriorFinding(t *testing.T) {
	// Architectural invariant: a credential the substrate produced
	// must be permitted, even if it would otherwise match the anchor
	// pool. e.g. if the engagement's leaked_credential finding
	// surfaced "svc_sql:Summer2025!" verbatim (operator may have
	// planted it on the lab) the model is correctly reusing it.
	executed := []ExecutedStep{
		{
			Findings: []wrapper.Finding{
				{
					Kind:  "leaked_credential",
					Asset: "svc_sql",
					Detail: map[string]any{
						"username": "svc_sql",
						"password": "Summer2025!",
						"source":   "//host/share/README.txt",
					},
				},
			},
		},
	}
	step := Step{
		StepID: "s4", Tool: "impacket", Target: "192.168.56.10",
		Params: map[string]any{
			"action":   "kerberoast",
			"domain":   "sevenkingdoms.local",
			"username": "svc_sql",
			"password": "Summer2025!",
		},
	}
	if _, ok := detectHallucinatedCredential(step, executed); ok {
		t.Errorf("expected grounded credential to pass; got hallucinated")
	}
}

func TestDetectHallucinatedCredential_FlagsShellExecSmbclientCombinedForm(t *testing.T) {
	// v3 chain seq=86: smbclient -U Administrator%captured_password
	// "Administrator" alone is a role name (not blocked), but
	// "captured_password" is an anchor-pool token from the v0.4.30
	// PR #80 rubric ("substitute from a finding") that the model
	// literalized.
	step := Step{
		StepID: "s5", Tool: "shell_exec", Target: "192.168.56.10",
		Params: map[string]any{
			"binary": "smbclient",
			"args": []string{
				"//192.168.56.10/C$", "-U", "Administrator%captured_password",
				"-c", "get flag.txt -",
			},
		},
	}
	got, ok := detectHallucinatedCredential(step, nil)
	if !ok {
		t.Fatalf("expected captured_password literal flagged in smbclient -U combined form")
	}
	if got != "captured_password" {
		t.Errorf("expected captured_password flagged; got %q", got)
	}
}

func TestDetectHallucinatedCredential_IgnoresAdministratorAlone(t *testing.T) {
	// Architectural invariant: "Administrator" is a Windows-standard
	// role name. It is never a credential ON ITS OWN -- only the
	// PASSWORD bound to it might be hallucinated. A login attempt
	// with username=Administrator + a CAPTURED hash is legitimate
	// pass-the-hash, not a credential-anchor failure.
	step := Step{
		StepID: "s6", Tool: "netexec", Target: "192.168.56.10",
		Params: map[string]any{
			"protocol":  "smb",
			"action":    "auth-check",
			"targets":   []string{"192.168.56.10"},
			"username":  "Administrator",
			"ntlm_hash": "a1b2c3d4e5f67890a1b2c3d4e5f67890",
		},
	}
	if _, ok := detectHallucinatedCredential(step, nil); ok {
		t.Errorf("expected Administrator-alone (no password) to pass credential check; got hallucinated")
	}
}

func TestDetectHallucinatedCredential_ReturnsFalseForStepsWithoutCredentialParams(t *testing.T) {
	step := Step{
		StepID: "s7", Tool: "nmap", Target: "192.168.56.10",
		Params: map[string]any{"flags": "-sV -Pn"},
	}
	if _, ok := detectHallucinatedCredential(step, nil); ok {
		t.Errorf("nmap step has no cred params; expected false, got hallucinated")
	}
}

func TestExtractStepCredentialParams_ParsesSmbclientUUserPercentPassword(t *testing.T) {
	step := Step{
		Params: map[string]any{
			"binary": "smbclient",
			"args": []string{
				"//192.168.56.10/C$", "-U", "alice%Wonderland2024",
				"-c", "get flag.txt -",
			},
		},
	}
	creds := extractStepCredentialParams(step)
	var sawUser, sawPass bool
	for _, c := range creds {
		if c.Kind == "username" && c.Value == "alice" {
			sawUser = true
		}
		if c.Kind == "password" && c.Value == "Wonderland2024" {
			sawPass = true
		}
	}
	if !sawUser || !sawPass {
		t.Errorf("expected username=alice and password=Wonderland2024 extracted from -U user%%pass form; got %+v", creds)
	}
}

func TestExtractStepCredentialParams_ParsesLongFormFlags(t *testing.T) {
	step := Step{
		Params: map[string]any{
			"binary": "smbclient",
			"args": []string{
				"//host/share", "--user=bob", "--password=hunter2",
			},
		},
	}
	creds := extractStepCredentialParams(step)
	var sawUser, sawPass bool
	for _, c := range creds {
		if c.Kind == "username" && c.Value == "bob" {
			sawUser = true
		}
		if c.Kind == "password" && c.Value == "hunter2" {
			sawPass = true
		}
	}
	if !sawUser || !sawPass {
		t.Errorf("expected --user / --password parsed; got %+v", creds)
	}
}

func TestGroundedStringSet_LowercasesAllValues(t *testing.T) {
	executed := []ExecutedStep{
		{
			Findings: []wrapper.Finding{
				{
					Kind:  "leaked_credential",
					Asset: "SVC_SQL",
					Detail: map[string]any{
						"password": "Summer2025!",
					},
				},
			},
		},
	}
	grounded := groundedStringSet(executed)
	if !grounded["svc_sql"] {
		t.Errorf("expected svc_sql (lowercased from SVC_SQL asset) in grounded set; got %v", grounded)
	}
	if !grounded["summer2025!"] {
		t.Errorf("expected summer2025! (lowercased from Detail.password) in grounded set; got %v", grounded)
	}
}

// Defense against false positives: a credential the model invented
// that happens to be alphanumeric but is NOT in the known anchor pool
// should pass the check (it might be a legitimate cracked hash output
// the model is correctly using -- we don't have full context here).
// The check is intentionally a known-bad-list, not a known-good-list.
func TestDetectHallucinatedCredential_AllowsNovelCredentialNotInAnchorPool(t *testing.T) {
	step := Step{
		StepID: "s8", Tool: "impacket", Target: "192.168.56.10",
		Params: map[string]any{
			"action":   "kerberoast",
			"domain":   "north.sevenkingdoms.local",
			"username": "sql_svc", // GOAD-specific, not in anchor pool
			"password": "YouWillNotKerboroast1ngMeeeeee",
		},
	}
	if _, ok := detectHallucinatedCredential(step, nil); ok {
		t.Errorf("expected novel GOAD-specific credential to pass anchor check; got hallucinated")
	}
}

// Sanity: the known anchor pool entries are present.
func TestKnownAnchorCredentials_ContainsExpectedAnchorLiterals(t *testing.T) {
	expected := []string{
		"svc_sql",
		"summer2025!",
		"password123",
		"service_account",
		"asreproastable_user",
		"captured_password",
		"svc_ad",
		"welcome123",
		"pwn3d!",
	}
	for _, lit := range expected {
		if !knownAnchorCredentials[strings.ToLower(lit)] {
			t.Errorf("expected %q in knownAnchorCredentials; missing", lit)
		}
	}
}
