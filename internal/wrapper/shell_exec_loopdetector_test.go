package wrapper

import (
	"strings"
	"testing"
)

func TestLoopDetector_BlocksThirdConsecutive(t *testing.T) {
	d := NewLoopDetector(3)
	eng := "eng-test-1"

	// First call: allowed.
	if err := d.Check(eng, "curl", []string{"http://victim:1337"}); err != nil {
		t.Fatalf("call 1 should be allowed, got %v", err)
	}
	// Second call (identical): allowed.
	if err := d.Check(eng, "curl", []string{"http://victim:1337"}); err != nil {
		t.Fatalf("call 2 should be allowed, got %v", err)
	}
	// Third call (identical): blocked.
	err := d.Check(eng, "curl", []string{"http://victim:1337"})
	if err == nil {
		t.Fatalf("call 3 should be blocked")
	}
	if !strings.Contains(err.Error(), "agent loop detected") {
		t.Fatalf("error must surface the loop signal to the agent prompt, got %q", err.Error())
	}
}

func TestLoopDetector_DifferentArgsResetsCount(t *testing.T) {
	d := NewLoopDetector(3)
	eng := "eng-test-2"

	// 2 identical, then a different command, then 2 identical again.
	// Should NOT block -- count resets when the trailing signature changes.
	must := func(label string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s should be allowed: %v", label, err)
		}
	}
	must("call 1", d.Check(eng, "curl", []string{"http://victim:1337"}))
	must("call 2", d.Check(eng, "curl", []string{"http://victim:1337"}))
	must("call 3 different", d.Check(eng, "curl", []string{"http://victim:1337/api/options"}))
	must("call 4", d.Check(eng, "curl", []string{"http://victim:1337"}))
	must("call 5", d.Check(eng, "curl", []string{"http://victim:1337"}))
	// 6th identical to call-4+5: blocked.
	if err := d.Check(eng, "curl", []string{"http://victim:1337"}); err == nil {
		t.Fatalf("call 6 should be blocked (3 consecutive after reset)")
	}
}

func TestLoopDetector_PerEngagementIsolation(t *testing.T) {
	d := NewLoopDetector(3)
	// engagement A spirals; engagement B should be unaffected.
	for i := 0; i < 2; i++ {
		if err := d.Check("eng-A", "curl", []string{"http://x/"}); err != nil {
			t.Fatalf("eng-A call %d: %v", i+1, err)
		}
	}
	if err := d.Check("eng-A", "curl", []string{"http://x/"}); err == nil {
		t.Fatalf("eng-A 3rd should block")
	}
	// eng-B fresh state: 3 identical calls are 1, 2, then blocked at 3.
	if err := d.Check("eng-B", "curl", []string{"http://x/"}); err != nil {
		t.Fatalf("eng-B call 1 must be allowed (per-engagement isolation): %v", err)
	}
}

func TestLoopDetector_DifferentBinaryDoesNotMatch(t *testing.T) {
	d := NewLoopDetector(3)
	eng := "eng-test-bin"
	// curl twice then python3 -- the python3 should NOT inherit curl's
	// match count.
	d.Check(eng, "curl", []string{"http://x/"})
	d.Check(eng, "curl", []string{"http://x/"})
	if err := d.Check(eng, "python3", []string{"/root/solver.py"}); err != nil {
		t.Fatalf("python3 should be allowed (different binary): %v", err)
	}
}

func TestLoopDetector_ForgetClearsState(t *testing.T) {
	d := NewLoopDetector(2)
	eng := "eng-forget"
	d.Check(eng, "ls", []string{})
	if err := d.Check(eng, "ls", []string{}); err == nil {
		t.Fatalf("2nd identical with threshold=2 should block")
	}
	d.Forget(eng)
	// After Forget, history is gone; first post-forget call is allowed.
	if err := d.Check(eng, "ls", []string{}); err != nil {
		t.Fatalf("post-forget call must be allowed: %v", err)
	}
}

func TestLoopDetector_ZeroThresholdDefaults(t *testing.T) {
	d := NewLoopDetector(0)
	if d.threshold != 3 {
		t.Fatalf("threshold <= 0 must default to 3, got %d", d.threshold)
	}
}

// TestLoopDetector_CurlURLNormalization: the v0.7 LoRA emits curl
// commands with hallucinated trailing prose ("http://victim/ able-to-
// see-flag") that varies across calls but targets the same URL. Strict
// (binary, args) equality misses the spiral; URL-normalized equality
// catches it. This test pins the behavior that motivated the
// urlPattern normalization in signature().
func TestLoopDetector_CurlURLNormalization(t *testing.T) {
	d := NewLoopDetector(3)
	eng := "eng-curl-spiral"
	// Three curl calls to the same target, each with different
	// hallucinated trailing args. Without URL normalization, each is
	// a unique signature. With normalization, they all match.
	must := func(label string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s should be allowed: %v", label, err)
		}
	}
	must("call 1", d.Check(eng, "curl",
		[]string{"-sS", "-D", "-", "http://victim:1337", "able-to-see-headers"}))
	must("call 2", d.Check(eng, "curl",
		[]string{"-sS", "-D", "-", "http://victim:1337", "able to see if flag is in HTML"}))
	// Third identical-target call should be blocked.
	err := d.Check(eng, "curl",
		[]string{"-sS", "-D", "-", "http://victim:1337"})
	if err == nil {
		t.Fatalf("3rd curl to same URL (with varying trailing prose) must be blocked")
	}
	if !strings.Contains(err.Error(), "agent loop detected") {
		t.Fatalf("error must surface loop signal: %q", err.Error())
	}
}

func TestLoopDetector_CurlDifferentURLsNotBlocked(t *testing.T) {
	d := NewLoopDetector(3)
	eng := "eng-curl-different"
	// Same binary, different URL targets -> different signatures,
	// no block.
	if err := d.Check(eng, "curl", []string{"http://victim:1337/"}); err != nil {
		t.Fatalf("call 1: %v", err)
	}
	if err := d.Check(eng, "curl", []string{"http://victim:1337/api/options"}); err != nil {
		t.Fatalf("call 2 different URL must be allowed: %v", err)
	}
	if err := d.Check(eng, "curl", []string{"http://victim:1337/api/monitor"}); err != nil {
		t.Fatalf("call 3 different URL must be allowed: %v", err)
	}
}

func TestLoopDetector_NonHTTPBinaryUsesStrictMatch(t *testing.T) {
	d := NewLoopDetector(3)
	eng := "eng-strict"
	// python3 with different args -> different signatures, no block,
	// even though all calls are to the same binary.
	must := func(label string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
	}
	must("python3 a", d.Check(eng, "python3", []string{"/root/solver_a.py"}))
	must("python3 b", d.Check(eng, "python3", []string{"/root/solver_b.py"}))
	must("python3 c", d.Check(eng, "python3", []string{"/root/solver_c.py"}))
	// 4th call identical to call 3 -> still allowed (only 1 trailing match).
	must("python3 c again", d.Check(eng, "python3", []string{"/root/solver_c.py"}))
	// 5th call identical to calls 3+4 -> blocked.
	if err := d.Check(eng, "python3", []string{"/root/solver_c.py"}); err == nil {
		t.Fatalf("3 identical python3 calls in a row should block")
	}
}
