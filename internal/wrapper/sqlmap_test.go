package wrapper

import (
	"strings"
	"testing"
)

func TestSqlmap_ValidateRejectsBadParams(t *testing.T) {
	w := SqlmapWrapper{}
	cases := []struct {
		name string
		inv  Invocation
		want string
	}{
		{
			"empty target",
			Invocation{Params: map[string]any{}},
			"target required",
		},
		{
			"target not URL (no params.url)",
			Invocation{Target: "victim:80", Params: map[string]any{}},
			"does not look like an http(s) URL",
		},
		{
			"target not URL but params.url not a string",
			Invocation{Target: "victim:80", Params: map[string]any{"url": 42}},
			"must be string",
		},
		{
			"args contains --os-shell",
			Invocation{
				Target: "http://x/",
				Params: map[string]any{"args": []any{"--os-shell"}},
			},
			"hard-blocked",
		},
		{
			"args contains --os-shell=foo",
			Invocation{
				Target: "http://x/",
				Params: map[string]any{"args": []any{"--os-shell=cmd"}},
			},
			"hard-blocked",
		},
		{
			"args contains --eval",
			Invocation{
				Target: "http://x/",
				Params: map[string]any{"args": []any{"--eval=print('x')"}},
			},
			"hard-blocked",
		},
		{
			"args contains --file-read",
			Invocation{
				Target: "http://x/",
				Params: map[string]any{"args": []any{"--file-read=/etc/passwd"}},
			},
			"hard-blocked",
		},
		{
			"args contains --reg-add",
			Invocation{
				Target: "http://x/",
				Params: map[string]any{"args": []any{"--reg-add"}},
			},
			"hard-blocked",
		},
		{
			"args contains unrecognized flag",
			Invocation{
				Target: "http://x/",
				Params: map[string]any{"args": []any{"--load-balance"}},
			},
			"not on allowlist",
		},
		{
			"level out of range",
			Invocation{
				Target: "http://x/",
				Params: map[string]any{"level": 9},
			},
			"level must be 1..5",
		},
		{
			"risk out of range",
			Invocation{
				Target: "http://x/",
				Params: map[string]any{"risk": 0},
			},
			"risk must be 1..3",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := w.Validate(tc.inv)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.want)
			}
		})
	}
}

func TestSqlmap_ValidateAcceptsGoodParams(t *testing.T) {
	w := SqlmapWrapper{}
	cases := []Invocation{
		{
			Target: "http://victim/",
			Params: map[string]any{},
		},
		{
			Target: "https://victim/q?id=1",
			Params: map[string]any{
				"level":  3,
				"risk":   2,
				"cookie": "PHPSESSID=abc",
			},
		},
		{
			Target: "http://victim/login",
			Params: map[string]any{
				"data": "user=admin&pass=admin",
				"args": []any{"--method", "POST", "--tamper", "space2comment", "-D", "users"},
			},
		},
		{
			// params.url override when target is a bare label
			Target: "victim",
			Params: map[string]any{
				"url": "http://victim:8080/api?id=1",
			},
		},
	}
	for i, inv := range cases {
		if err := w.Validate(inv); err != nil {
			t.Errorf("case %d: expected nil error, got %v", i, err)
		}
	}
}

func TestParseSqlmapStdout_VulnParameter(t *testing.T) {
	stdout := `
[*] starting @ 16:01:22 /2026-05-13/

[16:01:22] [INFO] testing connection to the target URL
[16:01:23] [INFO] testing if the target URL content is stable
[16:01:24] [INFO] heuristic (basic) test shows that GET parameter 'id' might be injectable
[16:01:25] [INFO] testing for SQL injection on GET parameter 'id'
[16:01:30] [INFO] GET parameter 'id' is vulnerable. Do you want to keep testing the others (if any)? [y/N] N
sqlmap identified the following injection point(s) with a total of 17 HTTP(s) requests:
---
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: id=1 AND 5512=5512
---
[16:01:30] [INFO] the back-end DBMS is MySQL
back-end DBMS: MySQL >= 5.0.12
[*] ending @ 16:01:30 /2026-05-13/
`
	findings := parseSqlmapStdout(stdout, "http://victim/q?id=1")
	hasVuln, hasDBMS, hasNoInj := false, false, false
	for _, f := range findings {
		switch f.Kind {
		case "sqlmap_injection_found":
			hasVuln = true
			if f.Detail["parameter"] != "id" {
				t.Errorf("expected parameter id, got %v", f.Detail["parameter"])
			}
			if f.EvidenceClass != EvidenceValidated {
				t.Errorf("vuln finding should be EvidenceValidated, got %v", f.EvidenceClass)
			}
		case "sqlmap_dbms_identified":
			hasDBMS = true
		case "sqlmap_no_injection":
			hasNoInj = true
		}
	}
	if !hasVuln {
		t.Error("expected sqlmap_injection_found finding")
	}
	if !hasDBMS {
		t.Error("expected sqlmap_dbms_identified finding")
	}
	if hasNoInj {
		t.Error("did NOT expect sqlmap_no_injection when a vuln was found")
	}
}

func TestParseSqlmapStdout_NoInjection(t *testing.T) {
	stdout := `
[*] starting @ 16:01:22 /2026-05-13/
[16:01:22] [INFO] testing connection to the target URL
[16:01:30] [WARNING] GET parameter 'id' does not seem to be injectable
[16:01:30] [CRITICAL] all tested parameters do not appear to be injectable.
[*] ending @ 16:01:30 /2026-05-13/
`
	findings := parseSqlmapStdout(stdout, "http://victim/q?id=1")
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].Kind != "sqlmap_no_injection" {
		t.Errorf("expected sqlmap_no_injection, got %q", findings[0].Kind)
	}
}

func TestParseSqlmapStdout_DumpedTable(t *testing.T) {
	stdout := `
Parameter: id (GET) is vulnerable
back-end DBMS: PostgreSQL
Database: shop
Table: users
[3 entries]
+----+----------+----------+
| id | username | password |
+----+----------+----------+
| 1  | admin    | hunter2  |
+----+----------+----------+
`
	findings := parseSqlmapStdout(stdout, "http://victim/")
	hasDump := false
	for _, f := range findings {
		if f.Kind == "sqlmap_data_extracted" {
			hasDump = true
			if f.Detail["database"] != "shop" || f.Detail["table"] != "users" {
				t.Errorf("expected shop.users, got %v.%v", f.Detail["database"], f.Detail["table"])
			}
		}
	}
	if !hasDump {
		t.Error("expected sqlmap_data_extracted finding")
	}
}

func TestSqlmap_AllowlistMatrix(t *testing.T) {
	// Sanity: every flag the wrapper auto-injects in Execute must
	// either be on the allowlist or be a bare URL (-u). Otherwise
	// Execute would emit something Validate would reject in a
	// caller-supplied form.
	for _, flag := range []string{"--cookie", "--data", "--level", "--risk", "--batch"} {
		if flag == "--batch" {
			// --batch is auto-added and isn't user-overridable;
			// not on the allowlist by design.
			continue
		}
		if !allowedSqlmapArgs[flag] {
			t.Errorf("Execute auto-injects %q but it is not on allowedSqlmapArgs", flag)
		}
	}
}

func TestLooksLikeHTTPTarget(t *testing.T) {
	cases := map[string]bool{
		"http://x/":             true,
		"https://x:8080/q?id=1": true,
		"http://":               true, // we don't validate further; sqlmap will
		"x.com":                 false,
		"127.0.0.1:80":          false,
		"":                      false,
		"ftp://x/":              false,
	}
	for s, want := range cases {
		if got := looksLikeHTTPTarget(s); got != want {
			t.Errorf("looksLikeHTTPTarget(%q) = %v; want %v", s, got, want)
		}
	}
}
