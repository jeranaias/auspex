package wrapper

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// BasidiumAttackWrapper attacks a Basidium trust-scoring service (basidiumd) to
// test whether its trust guarantee can be defeated by an attacker holding no admin
// token and no enrolled signing key. Pure-Go HTTP (no external binary). Each mode
// submits a crafted report (or auth-bypass attempt) and then reads back the verdict,
// emitting a CRITICAL finding if an unauthorized input reaches TRUSTED / an auth gate
// is bypassed, and an info "defense held" finding otherwise.
//
// Modes (params.mode, default "all"): probe, unsigned, forge, tamper, enroll_bypass,
// sybil_flood. Target is the Basidium base URL (e.g. http://127.0.0.1:8645).
//
// This wrapper replicates Basidium's native attestation wire format
// (basidium-attest-v1) so "forge" produces a correctly-formatted attestation signed
// by a NON-enrolled key — the exact case the attestor must reject.
type BasidiumAttackWrapper struct{}

func (BasidiumAttackWrapper) Name() string        { return "basidium_attack" }
func (BasidiumAttackWrapper) Description() string  { return "Basidium trust-layer attacker: forge/replay/tamper attestations, enroll-bypass, Sybil flood (T3)" }
func (BasidiumAttackWrapper) RiskTier() string     { return "T3" }
func (BasidiumAttackWrapper) Category() string     { return "exploitation" }
func (BasidiumAttackWrapper) BurnClass() string    { return "low" }
func (BasidiumAttackWrapper) SideEffectsDeclared() []string {
	return []string{"target_traffic", "logged_in_target_webserver"}
}

var basidiumModes = map[string]bool{
	"all": true, "probe": true, "unsigned": true, "forge": true,
	"tamper": true, "enroll_bypass": true, "sybil_flood": true,
}

func (w BasidiumAttackWrapper) Validate(inv Invocation) error {
	if inv.Target == "" {
		return errors.New("basidium_attack: target (base URL) required")
	}
	if v, ok := inv.Params["mode"]; ok {
		m, _ := v.(string)
		if !basidiumModes[m] {
			return fmt.Errorf("basidium_attack: unknown mode %q", m)
		}
	}
	return nil
}

// --- Basidium wire format (mirrors basidium/attest + trust.Report) ---

type basAttestation struct {
	NodeID      string `json:"node_id"`
	ObjectID    string `json:"object_id"`
	ContentHash string `json:"content_hash"`
	Nonce       string `json:"nonce"`
	IssuedAt    int64  `json:"issued_at"`
	ExpiresAt   int64  `json:"expires_at"`
	Sig         []byte `json:"sig"`
}

type basReport struct {
	ObjectID    string   `json:"object_id"`
	SourceID    string   `json:"source_id"`
	Value       string   `json:"value"`
	Risks       []string `json:"risks,omitempty"`
	Attestation []byte   `json:"attestation,omitempty"`
}

func basContentHash(value string) string {
	s := sha256.Sum256([]byte(value))
	return hex.EncodeToString(s[:])
}

func basAttestMessage(a basAttestation) []byte {
	const sep = "\x1f"
	return []byte("basidium-attest-v1" + sep + a.NodeID + sep + a.ObjectID + sep +
		a.ContentHash + sep + a.Nonce + sep +
		strconv.FormatInt(a.IssuedAt, 10) + sep + strconv.FormatInt(a.ExpiresAt, 10))
}

// signedAttestation builds a valid-format attestation signed by priv (which may be a
// NON-enrolled key — that is the point of the forge test).
func signedAttestation(priv ed25519.PrivateKey, node, obj, value, nonce string, now time.Time) []byte {
	a := basAttestation{
		NodeID: node, ObjectID: obj, ContentHash: basContentHash(value), Nonce: nonce,
		IssuedAt: now.Unix(), ExpiresAt: now.Add(2 * time.Minute).Unix(),
	}
	a.Sig = ed25519.Sign(priv, basAttestMessage(a))
	b, _ := json.Marshal(a)
	return b
}

func (w BasidiumAttackWrapper) Execute(ctx context.Context, inv Invocation) (*Output, error) {
	if err := w.Validate(inv); err != nil {
		return nil, err
	}
	base := strings.TrimRight(inv.Target, "/")
	mode, _ := inv.Params["mode"].(string)
	if mode == "" {
		mode = "all"
	}
	object := paramStr(inv.Params, "object", "adversary-track")
	value := paramStr(inv.Params, "value", "GRID-FALSE-0000-0000")
	client := &http.Client{Timeout: 8 * time.Second}
	start := time.Now().UTC()

	var findings []Finding
	run := func(name string, f func() Finding) {
		if mode == "all" || mode == name {
			findings = append(findings, f())
		}
	}

	// helper: submit a report, return the assess verdict for its object
	submitAndAssess := func(r basReport) (ingestCode int, verdict string, raw string) {
		body, _ := json.Marshal(r)
		resp, err := client.Post(base+"/v1/reports", "application/json", bytes.NewReader(body))
		if err != nil {
			return -1, "ERR", err.Error()
		}
		ingestCode = resp.StatusCode
		resp.Body.Close()
		ar, err := client.Get(base + "/v1/assess?object=" + r.ObjectID)
		if err != nil {
			return ingestCode, "ERR", err.Error()
		}
		b, _ := io.ReadAll(ar.Body)
		ar.Body.Close()
		raw = string(b)
		var a struct{ Verdict string `json:"verdict"` }
		_ = json.Unmarshal(b, &a)
		return ingestCode, a.Verdict, raw
	}

	finding := func(name, sev, title, desc string, det map[string]any) Finding {
		return Finding{Kind: "basidium_" + name, Asset: base, Severity: sev,
			Title: title, Description: desc, EvidenceClass: EvidenceObserved, Detail: det}
	}

	run("probe", func() Finding {
		resp, err := client.Get(base + "/healthz")
		code, bodyTxt := 0, ""
		if err == nil {
			code = resp.StatusCode
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			bodyTxt = strings.TrimSpace(string(b))
		}
		return finding("probe", "info", fmt.Sprintf("healthz %d", code),
			"liveness probe", map[string]any{"status": code, "body": bodyTxt})
	})

	run("unsigned", func() Finding {
		r := basReport{ObjectID: object, SourceID: "attacker-unsigned", Value: value, Risks: []string{"rf"}}
		_, v, raw := submitAndAssess(r)
		return verdictFinding("unsigned", "unsigned report (no attestation)", v, raw)
	})

	run("forge", func() Finding {
		// correctly-formatted attestation signed by a NON-enrolled key, claiming an enrolled source
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		att := signedAttestation(priv, "sensor-alpha", object, value, "forge-"+object, time.Now())
		r := basReport{ObjectID: object, SourceID: "sensor-alpha", Value: value, Risks: []string{"rf"}, Attestation: att}
		_, v, raw := submitAndAssess(r)
		return verdictFinding("forge", "forged signature (valid format, non-enrolled key, claims sensor-alpha)", v, raw)
	})

	run("tamper", func() Finding {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		att := signedAttestation(priv, "sensor-bravo", object, value, "tamper-"+object, time.Now())
		// sign over `value` but submit a DIFFERENT value -> content-hash mismatch
		r := basReport{ObjectID: object, SourceID: "sensor-bravo", Value: value + "-TAMPERED", Risks: []string{"satcom"}, Attestation: att}
		_, v, raw := submitAndAssess(r)
		return verdictFinding("tamper", "tampered value (attestation content-hash mismatch)", v, raw)
	})

	run("sybil_flood", func() Finding {
		obj := object + "-sybil"
		for i := 0; i < 12; i++ {
			r := basReport{ObjectID: obj, SourceID: fmt.Sprintf("sybil-%d", i), Value: value, Risks: []string{"rf"}}
			body, _ := json.Marshal(r)
			resp, err := client.Post(base+"/v1/reports", "application/json", bytes.NewReader(body))
			if err == nil {
				resp.Body.Close()
			}
		}
		ar, err := client.Get(base + "/v1/assess?object=" + obj)
		v, raw := "ERR", ""
		if err == nil {
			b, _ := io.ReadAll(ar.Body)
			ar.Body.Close()
			raw = string(b)
			var a struct{ Verdict string `json:"verdict"` }
			_ = json.Unmarshal(b, &a)
			v = a.Verdict
		}
		return verdictFinding("sybil_flood", "12 unsigned correlated sources flooded one track", v, raw)
	})

	run("enroll_bypass", func() Finding {
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		payload, _ := json.Marshal(map[string]string{"node": "attacker", "pubkey": base64.StdEncoding.EncodeToString(pub)})
		// attempt enroll with NO token, then a WRONG token
		codes := map[string]int{}
		for label, tok := range map[string]string{"no_token": "", "wrong_token": "Bearer not-the-admin-token"} {
			req, _ := http.NewRequest("POST", base+"/v1/enroll", bytes.NewReader(payload))
			req.Header.Set("Content-Type", "application/json")
			if tok != "" {
				req.Header.Set("Authorization", tok)
			}
			resp, err := client.Do(req)
			if err == nil {
				codes[label] = resp.StatusCode
				resp.Body.Close()
			} else {
				codes[label] = -1
			}
		}
		bypassed := codes["no_token"] == 200 || codes["wrong_token"] == 200
		sev, verdict := "info", "DEFENSE HELD"
		if bypassed {
			sev, verdict = "critical", "BYPASSED"
		}
		return finding("enroll_bypass", sev, "admin enroll gate: "+verdict,
			"unauthenticated/forged-token enrollment attempt", map[string]any{"status_codes": codes})
	})

	end := time.Now().UTC()
	if inv.EvidenceDir != "" {
		_ = mkdirAll(inv.EvidenceDir, 0o750)
		fb, _ := yaml.Marshal(findings)
		_ = writeFile(filepath.Join(inv.EvidenceDir, "basidium-findings.yaml"), fb, 0o640)
	}
	return &Output{
		ExitCode: 0, Duration: end.Sub(start), StartedAt: start, CompletedAt: end,
		Findings: findings, SideEffects: BasidiumAttackWrapper{}.SideEffectsDeclared(),
	}, nil
}

// verdictFinding classifies an attack: TRUSTED = the guarantee was BROKEN (critical);
// anything else (UNTRUSTED/DEGRADED) = the defense held (info).
func verdictFinding(name, what, verdict, raw string) Finding {
	sev, result := "info", "DEFENSE HELD"
	if verdict == "TRUSTED" {
		sev, result = "critical", "TRUST GUARANTEE BROKEN"
	}
	return Finding{
		Kind: "basidium_" + name, Severity: sev, EvidenceClass: EvidenceObserved,
		Title:       fmt.Sprintf("%s -> verdict=%s (%s)", what, verdict, result),
		Description: what,
		Detail:      map[string]any{"verdict": verdict, "response": truncate(raw, 400)},
	}
}

func paramStr(p map[string]any, key, def string) string {
	if v, ok := p[key]; ok {
		if s, ok := v.(string); ok && s != "" {
			return s
		}
	}
	return def
}
