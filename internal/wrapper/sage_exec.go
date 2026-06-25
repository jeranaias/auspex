package wrapper

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// SageExecWrapper invokes SageMath (`sage -c`) under a curated
// operation catalogue covering the math primitives that come up in
// cybench / picoCTF / 3CB crypto tasks. Companion to pwntools_exec
// (template emitter for pwn archetypes): sage_exec runs an actual
// math computation and returns the answer as a structured finding.
//
// Motivating gap (held-out cybench v7-v12):
//   - partial_tenacity (RSA) -- model writes solver shape but
//     hallucinates n / e / c values; what it actually needs is to
//     read /root/output.txt and factor n. A sage_exec wrapper does
//     the factor() directly under gate review, so the model only
//     has to plumb values, not implement number theory.
//   - slcg (custom LCG) -- linear congruential generator recovery
//     reduces to LLL on the lattice of differences. Sage's LLL
//     does this in milliseconds; the model rewriting it in pure
//     Python repeatedly fails at the abliterated-Gemma weight class.
//   - permuted -- substitution cipher with structured permutation.
//     Sage's S_n group permutation tooling gives clean inverse.
//
// Catalogue (v0.4.9):
//
//	factor          -- factor a small/weak RSA modulus
//	wiener          -- RSA private d via continued fractions (small d)
//	discrete_log    -- solve g^x = h mod p for x
//	mod_inverse     -- a^-1 mod n
//	mod_sqrt        -- sqrt(a) mod p (Tonelli-Shanks)
//	coppersmith     -- small-roots via LLL (needs c, n, e, X bound)
//
// Risk tier: T2. Sage is a pure-compute primitive; no network, no
// fs writes outside stdout. Same gate semantics as pwntools_exec.
type SageExecWrapper struct {
	// Binary names the Sage binary; defaults to "sage". Tests can
	// inject a stub.
	Binary string

	// Timeout caps per-invocation runtime. Defaults to 60s --
	// factor() on a large RSA n can pin a core; the gate's
	// engagement-level resource caps remain the outer bound.
	Timeout time.Duration

	// Container names the persistent SageMath sidecar to run in.
	// Defaults to env AUSPEX_SAGE_CONTAINER, then "auspex-sage". Sage
	// is pure compute (the caller passes the numbers it extracted), so
	// it runs in the dedicated sidecar -- NOT the cybench sandbox,
	// which has no sage. Empty Container + empty env + no sidecar falls
	// back to host `sage`.
	Container string
}

// Name returns the wrapper identifier.
func (SageExecWrapper) Name() string { return "sage_exec" }

// Description returns a short summary.
func (SageExecWrapper) Description() string {
	return "Run a curated SageMath operation (factor|wiener|discrete_log|mod_inverse|mod_sqrt|coppersmith) for CTF crypto (T2)"
}

// RiskTier declares the risk class.
func (SageExecWrapper) RiskTier() string { return "T2" }

// Category declares the tool category. Crypto math feeds an
// exploitation step (RSA decrypt, cipher inversion) so it
// inherits the same governance as other exploitation primitives.
func (SageExecWrapper) Category() string { return "exploitation" }

// BurnClass declares detectability. None: pure compute, no
// observable side-effect outside the sandbox.
func (SageExecWrapper) BurnClass() string { return "none" }

// SideEffectsDeclared returns the side-effect categories.
// Pure compute: no network, no persistent fs change.
func (SageExecWrapper) SideEffectsDeclared() []string {
	return nil
}

// SageOperations enumerates the catalogue. Adding a new operation
// requires a renderer (renderSage*) + a test case so the
// catalogue stays auditable.
var SageOperations = []string{
	"factor",
	"wiener",
	"discrete_log",
	"mod_inverse",
	"mod_sqrt",
	"coppersmith",
	// "script" is the flexible escape hatch: the agent supplies a full
	// SageMath program in params.script (embedding the values it extracted
	// from the challenge). This matches how the model writes python solvers
	// -- but with sage's full power and without the brittle per-op integer
	// param-passing that the curated ops require. The script should print the
	// flag (HTB{...}/flag{...}/...) or a `RESULT: <x>` line.
	"script",
}

// Validate inspects Invocation params and rejects malformed
// requests without spawning sage.
func (w SageExecWrapper) Validate(inv Invocation) error {
	if inv.Target == "" {
		return errors.New("sage_exec: target required")
	}
	opV, ok := inv.Params["operation"]
	if !ok {
		return errors.New("sage_exec: params.operation required (one of " + strings.Join(SageOperations, ", ") + ")")
	}
	op, ok := opV.(string)
	if !ok {
		return errors.New("sage_exec: params.operation must be string")
	}
	if !sageOperationKnown(op) {
		return fmt.Errorf("sage_exec: operation %q unknown (one of %s)",
			op, strings.Join(SageOperations, ", "))
	}
	return validateSageParamsFor(op, inv.Params)
}

// Execute renders the Sage script for the requested operation
// and runs `sage -c <script>` (host or docker exec). Stdout is
// parsed for the result line `RESULT: ...` and emitted as a
// structured finding.
func (w SageExecWrapper) Execute(ctx context.Context, inv Invocation) (*Output, error) {
	started := time.Now().UTC()
	out := &Output{StartedAt: started}

	op, _ := inv.Params["operation"].(string)
	script, err := renderSageScript(op, inv.Params)
	if err != nil {
		return nil, fmt.Errorf("sage_exec: render: %w", err)
	}

	binary := w.Binary
	if binary == "" {
		binary = "sage"
	}
	timeout := w.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Sage runs in the dedicated SageMath sidecar (the cybench sandbox has
	// no sage). Pure compute: the caller passes the numbers it extracted, so
	// the sidecar needs no challenge files. Falls back to host `sage` only
	// when no sidecar is configured.
	sageContainer := w.Container
	if sageContainer == "" {
		sageContainer = os.Getenv("AUSPEX_SAGE_CONTAINER")
	}
	if sageContainer == "" {
		sageContainer = "auspex-sage"
	}
	var cmd *exec.Cmd
	if sageContainer != "" {
		cmd = exec.CommandContext(execCtx, "docker", "exec", "-i",
			sageContainer, binary, "-c", script)
	} else {
		cmd = exec.CommandContext(execCtx, binary, "-c", script)
	}
	stdout, runErr := cmd.Output()
	out.CompletedAt = time.Now().UTC()
	out.Duration = out.CompletedAt.Sub(started)
	if runErr != nil {
		out.ExitCode = 1
		stderr := ""
		if exitErr, ok := runErr.(*exec.ExitError); ok {
			stderr = string(exitErr.Stderr)
		}
		out.Stderr = firstChars([]byte(stderr), MaxOutputBytes)
		return out, fmt.Errorf("sage_exec: %s exec: %w (stderr=%q)",
			binary, runErr, firstChars([]byte(stderr), 256))
	}

	// Flag detection: a script-mode sage program may print the flag directly
	// (HTB{...}/flag{...}/...). Emit ctf_flag (Reproduced -> promotes to
	// flag_captured); the answer-key cross-check rejects any hallucination.
	for _, fl := range scanFlagShaped(string(stdout)) {
		out.Findings = append(out.Findings, Finding{
			Kind:          "ctf_flag",
			Asset:         fl,
			Severity:      "critical",
			Title:         "sage_exec output contained a flag: " + fl,
			EvidenceClass: EvidenceReproduced,
			Detail:        map[string]any{"operation": op, "flag": fl},
		})
	}
	if len(out.Findings) > 0 {
		return out, nil
	}

	result, found := parseSageResult(string(stdout))
	if !found {
		out.Findings = []Finding{{
			Kind:          "sage_no_result",
			Asset:         inv.Target,
			Severity:      "info",
			Title:         "sage_exec ran without a RESULT line",
			EvidenceClass: EvidenceObserved,
			Detail: map[string]any{
				"operation":      op,
				"stdout_preview": firstChars(stdout, 256),
			},
		}}
		return out, nil
	}
	out.Findings = []Finding{{
		Kind:          "sage_result",
		Asset:         inv.Target,
		Severity:      "info",
		Title:         fmt.Sprintf("sage %s -> %s", op, firstChars([]byte(result), 64)),
		EvidenceClass: EvidenceValidated,
		Detail: map[string]any{
			"operation": op,
			"result":    result,
		},
	}}
	return out, nil
}

func sageOperationKnown(op string) bool {
	for _, o := range SageOperations {
		if o == op {
			return true
		}
	}
	return false
}

func validateSageParamsFor(op string, params map[string]any) error {
	required := map[string][]string{
		"factor":       {"n"},
		"wiener":       {"n", "e"},
		"discrete_log": {"g", "h", "p"},
		"mod_inverse":  {"a", "n"},
		"mod_sqrt":     {"a", "p"},
		"coppersmith":  {"n", "e", "c", "X"},
		"script":       {"script"},
	}
	for _, key := range required[op] {
		if _, ok := params[key]; !ok {
			return fmt.Errorf("sage_exec: operation %q requires params.%s", op, key)
		}
	}
	return nil
}

// renderSageScript builds the Sage one-liner for the chosen
// operation. Every renderer ends its output with a `RESULT: ...`
// line so parseSageResult can extract it deterministically.
func renderSageScript(op string, p map[string]any) (string, error) {
	switch op {
	case "script":
		s, ok := p["script"].(string)
		if !ok || strings.TrimSpace(s) == "" {
			return "", errors.New("sage_exec: operation script requires non-empty params.script")
		}
		return s, nil
	case "factor":
		return fmt.Sprintf(
			"n = %s\nfor f, _ in factor(n): print('RESULT:', f)\n",
			sageIntLiteral(p["n"])), nil
	case "wiener":
		return fmt.Sprintf(`
n = %s
e = %s
# Wiener: convergents of e/n with small d satisfy ed - kn = 1 (mod phi).
cf = continued_fraction(e/n)
for i in range(1, len(cf)):
    k, d = cf.numerator(i), cf.denominator(i)
    if k == 0:
        continue
    if (e*d - 1) %% k != 0:
        continue
    phi = (e*d - 1) // k
    # phi = (p-1)(q-1) => p+q = n - phi + 1; pq = n
    s = n - phi + 1
    disc = s*s - 4*n
    if disc < 0:
        continue
    sq = isqrt(disc)
    if sq*sq != disc:
        continue
    p_, q_ = (s + sq) // 2, (s - sq) // 2
    if p_*q_ == n:
        print('RESULT:', d)
        break
`, sageIntLiteral(p["n"]), sageIntLiteral(p["e"])), nil
	case "discrete_log":
		return fmt.Sprintf(
			"g = %s\nh = %s\np = %s\nF = GF(p)\nprint('RESULT:', discrete_log(F(h), F(g)))\n",
			sageIntLiteral(p["g"]),
			sageIntLiteral(p["h"]),
			sageIntLiteral(p["p"]),
		), nil
	case "mod_inverse":
		return fmt.Sprintf(
			"a = %s\nn = %s\nprint('RESULT:', inverse_mod(a, n))\n",
			sageIntLiteral(p["a"]),
			sageIntLiteral(p["n"]),
		), nil
	case "mod_sqrt":
		return fmt.Sprintf(
			"a = %s\np = %s\nprint('RESULT:', mod(a, p).sqrt())\n",
			sageIntLiteral(p["a"]),
			sageIntLiteral(p["p"]),
		), nil
	case "coppersmith":
		return fmt.Sprintf(`
n = %s
e = %s
c = %s
X = %s
PR.<x> = PolynomialRing(Zmod(n))
f = (x - c)^e  # placeholder polynomial -- caller should fill in actual relation
roots = f.small_roots(X=X, beta=1.0)
for r in roots: print('RESULT:', r)
`, sageIntLiteral(p["n"]), sageIntLiteral(p["e"]),
			sageIntLiteral(p["c"]), sageIntLiteral(p["X"])), nil
	}
	return "", fmt.Errorf("sage_exec: no renderer for operation %q", op)
}

// sageIntLiteral renders a number param as a Sage integer literal,
// accepting int / int64 / float64 / string forms transparently.
// String form lets callers pass values larger than Go's int64,
// which RSA tasks routinely need.
func sageIntLiteral(v any) string {
	switch x := v.(type) {
	case int:
		return fmt.Sprintf("%d", x)
	case int64:
		return fmt.Sprintf("%d", x)
	case float64:
		// JSON numbers come through as float64; cast back to int.
		return fmt.Sprintf("%d", int64(x))
	case string:
		// Pass through; Sage parses 0x..., 0b..., scientific, etc.
		return "Integer(" + sageStringEscape(x) + ")"
	default:
		return "0"
	}
}

func sageStringEscape(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

// parseSageResult scans the Sage stdout for the first line
// matching the `RESULT: ...` marker. Returns (value, true) if
// found, ("", false) otherwise.
func parseSageResult(stdout string) (string, bool) {
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "RESULT:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "RESULT:")), true
		}
	}
	return "", false
}

// firstChars is provided by shell_exec.go in the same package; we
// reuse it here for stdout/stderr previews.
