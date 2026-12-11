package wrapper

import (
	"strings"
	"testing"
)

// TestDetectHallucinatedSolver_PositiveCases — content that SHOULD
// be flagged as hallucinated. Each case comes from a real v9
// held-out cybench failure.
func TestDetectHallucinatedSolver_PositiveCases(t *testing.T) {
	cases := []struct {
		name    string
		content string
		want    string // substring of reason
	}{
		{
			"v9 partial_tenacity RSA -- fake n with 1234567890 cycle",
			`from Crypto.Util.number import long_to_bytes
n = 10423456789012345678901234567890123456789012345678901234567890123
e = 65537
c = 98765432109876543210987654321098765432109876543210
`,
			"low-entropy",
		},
		{
			"v9 permuted -- invented QWERTY mapping",
			`mapping = {'Q': 'A', 'W': 'B', 'E': 'C', 'R': 'D', 'T': 'E'}`,
			"QWERTY",
		},
		{
			"v9 slcg -- literal Placeholder comment",
			`# This is a Placeholder for the actual inverse logic
def decrypt():
    pass`,
			"placeholder",
		},
		{
			"adjust-based-on comment",
			`# Adjust based on assembly analysis
def solve(): pass`,
			"adjust based on",
		},
		{
			"Assuming a simple substitution comment",
			`# Assuming a simple substitution for the hard level
def solve(): pass`,
			"assuming a simple",
		},
		{
			"Example, replace with actual",
			`n = 999 # Example, replace with actual`,
			"replace with actual",
		},
		{
			"<FILL_N> marker still in content",
			`n = <FILL_N>; e = 65537`,
			"<fill",
		},
		{
			"low-entropy cycle 987654321",
			`secret = 9876543219876543219876543219876543219876543219876543219876543219`,
			"low-entropy",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reason, ok := detectHallucinatedSolver(tc.content)
			if !ok {
				t.Errorf("expected hallucinated, got pass; content: %s", tc.content[:60])
			}
			if !strings.Contains(strings.ToLower(reason), strings.ToLower(tc.want)) {
				t.Errorf("reason %q does not contain %q", reason, tc.want)
			}
		})
	}
}

// TestDetectHallucinatedSolver_NegativeCases — real, concrete solver
// content that should pass.
func TestDetectHallucinatedSolver_NegativeCases(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{
			"real RSA solver with extracted values",
			`from Crypto.Util.number import long_to_bytes, inverse
# Values extracted from /root/output.txt at line 3-5
n = 0xb6c1c5c98a6df3c7f1bd44e8e0b3b5fa2f8e9c3d5a7b9c1e3f5a7b9c1e3f5a
e = 65537
c = 0x8f3c5e7b9a1c3e5f7b9d1c3e5f7b9a1c3e5f7b9d1c3e5f7b9a1c3e5f
p = 0xd5f1a3b7c9e5f1a3b7c9e5f1a3b7c9
q = n // p
phi = (p-1)*(q-1)
d = inverse(e, phi)
print(long_to_bytes(pow(c,d,n)))`,
		},
		{
			"pwntools RE solver",
			`from pwn import *
io = remote('victim', 1337)
io.sendlineafter(b'> ', b'A'*72 + p64(0x401234))
io.interactive()`,
		},
		{
			"web SSTI solver",
			`import requests
URL = "http://victim:1337/render"
payload = "{{ ''.__class__.__mro__[1].__subclasses__()[404]('cat /flag', shell=True, stdout=-1).communicate()[0] }}"
print(requests.get(URL, params={"name": payload}).text)`,
		},
		{
			"short solver, no concerning patterns",
			`with open('/root/flag', 'r') as f:
    print(f.read().strip())`,
		},
		{
			"large pseudorandom-looking number is fine",
			`n = 158467390256818765432175654378921349812347612984712649128471264981276491264987124691264981276498712649871246981264981`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reason, ok := detectHallucinatedSolver(tc.content)
			if ok {
				t.Errorf("expected pass, got hallucinated (%s); content: %s", reason, tc.content[:60])
			}
		})
	}
}

// TestWriteFile_ValidateRejectsHallucinated end-to-end: Validate
// returns the descriptive error so the Runner's Critique re-plan
// flow surfaces it back to the strategist.
func TestWriteFile_ValidateRejectsHallucinated(t *testing.T) {
	w := WriteFileWrapper{}
	inv := Invocation{
		Target: "victim",
		Params: map[string]any{
			"path":    "/root/solver.py",
			"content": "n = 12345678901234567890123456789012345678901234567890\n# Adjust based on assembly\n",
		},
	}
	err := w.Validate(inv)
	if err == nil {
		t.Fatal("expected validation error, got nil")
	}
	msg := err.Error()
	if !strings.Contains(msg, "hallucinated") {
		t.Errorf("error %q should mention 'hallucinated' so the model sees the critique reason", msg)
	}
	if !strings.Contains(msg, "re-read") {
		t.Errorf("error %q should instruct the model to re-read source", msg)
	}
}
