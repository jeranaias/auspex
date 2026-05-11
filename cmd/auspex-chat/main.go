// Command auspex-chat is a local web chat UI for testing LLM
// variants auspex talks to. Drives the abliterated Gemma 4 via
// rigrun's vLLM endpoint, with on-demand variant switching and
// regeneration at any strength value the operator picks.
//
// Architecture:
//
//   - Serves index.html (embedded) at /
//   - /api/config           -- defaults from env
//   - /api/chat   (POST)    -- proxies to <endpoint>/v1/chat/completions
//   - /api/variants         -- list strength variants present on rigrun
//   - /api/active           -- which variant vLLM is currently serving
//   - /api/switch   (POST)  -- swap vLLM to a different variant
//   - /api/regenerate (POST)-- ablate at a new strength value
//   - /api/job-status       -- progress of the in-flight job
//
// rigrun-side orchestration uses SSH. Auspex-chat shells out to
// `ssh exx@<rigrun-host>` for swap + regen.
package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

//go:embed index.html
var indexHTML []byte

type serverConfig struct {
	Endpoint     string
	DefaultModel string
	AuthToken    string
	RigrunSSH    string // user@host for SSH (default exx@100.109.172.64)
}

// jobState tracks the current async job (swap or regen).
type jobState struct {
	mu       sync.Mutex
	id       string
	kind     string // "switch" | "regenerate"
	strength float64
	status   string // "queued" | "running" | "complete" | "error"
	message  string
	progress string
	started  time.Time
	finished time.Time
}

func (j *jobState) snapshot() map[string]any {
	j.mu.Lock()
	defer j.mu.Unlock()
	return map[string]any{
		"id":       j.id,
		"kind":     j.kind,
		"strength": j.strength,
		"status":   j.status,
		"message":  j.message,
		"progress": j.progress,
		"started":  j.started.Format(time.RFC3339),
		"finished": j.finished.Format(time.RFC3339),
	}
}

func (j *jobState) set(status, message, progress string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.status = status
	j.message = message
	j.progress = progress
	if status == "complete" || status == "error" {
		j.finished = time.Now()
	}
}

func (j *jobState) busy() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.status == "queued" || j.status == "running"
}

func main() {
	port := getEnv("AUSPEX_CHAT_PORT", "9091")
	cfg := &serverConfig{
		Endpoint:     strings.TrimRight(getEnv("AUSPEX_LLM_ENDPOINT", "http://100.109.172.64:8080"), "/"),
		DefaultModel: getEnv("AUSPEX_LLM_MODEL", "gemma-4-31b-abliterated"),
		AuthToken:    os.Getenv("AUSPEX_LLM_TOKEN"),
		RigrunSSH:    getEnv("AUSPEX_RIGRUN_SSH", "exx@100.109.172.64"),
	}
	job := &jobState{status: "complete", message: "idle"}

	mux := http.NewServeMux()
	mux.Handle("/", indexHandler())
	mux.Handle("/api/config", configHandler(cfg))
	mux.Handle("/api/chat", chatHandler(cfg))
	mux.Handle("/api/variants", variantsHandler(cfg))
	mux.Handle("/api/active", activeHandler(cfg))
	mux.Handle("/api/switch", switchHandler(cfg, job))
	mux.Handle("/api/regenerate", regenerateHandler(cfg, job))
	mux.Handle("/api/job-status", jobStatusHandler(job))

	log.Printf("auspex-chat listening on http://localhost:%s", port)
	log.Printf("  endpoint     : %s", cfg.Endpoint)
	log.Printf("  default model: %s", cfg.DefaultModel)
	log.Printf("  rigrun ssh   : %s", cfg.RigrunSSH)
	if err := http.ListenAndServe(":"+port, mux); err != nil { //nolint:gosec
		log.Fatal(err)
	}
}

func getEnv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func indexHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(indexHTML)
	})
}

func configHandler(cfg *serverConfig) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"endpoint":      cfg.Endpoint,
			"default_model": cfg.DefaultModel,
			"rigrun_ssh":    cfg.RigrunSSH,
		})
	})
}

func chatHandler(cfg *serverConfig) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		defer r.Body.Close() //nolint:errcheck

		var bodyMap map[string]any
		if err := json.Unmarshal(body, &bodyMap); err == nil {
			if _, ok := bodyMap["model"]; !ok {
				bodyMap["model"] = cfg.DefaultModel
				body, _ = json.Marshal(bodyMap)
			}
		}

		req, err := http.NewRequestWithContext(r.Context(), http.MethodPost,
			cfg.Endpoint+"/v1/chat/completions", bytes.NewReader(body))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		if cfg.AuthToken != "" {
			req.Header.Set("Authorization", "Bearer "+cfg.AuthToken)
		}

		client := &http.Client{Timeout: 5 * time.Minute}
		startedAt := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			http.Error(w, fmt.Sprintf("upstream: %v", err), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close() //nolint:errcheck
		respBody, _ := io.ReadAll(resp.Body)
		w.Header().Set("X-Auspex-Latency-MS", fmt.Sprintf("%d", time.Since(startedAt).Milliseconds()))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(respBody)
	})
}

// variantsHandler lists abliterated variants on rigrun.
// Discovery: find /data/rigrun/models/gemma-4-31b-it-abliterated*
func variantsHandler(cfg *serverConfig) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		out, err := ssh(cfg, "ls -d /data/rigrun/models/gemma-4-31b-it-abliterated* /data/rigrun/models/gemma-4-31B-it 2>/dev/null")
		if err != nil {
			http.Error(w, "ssh: "+err.Error(), http.StatusBadGateway)
			return
		}
		variants := []map[string]any{}
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			v := map[string]any{
				"path": line,
				"name": pathName(line),
			}
			// Try to read bench score if present.
			if score := readBenchScore(cfg, line); score != nil {
				v["bench"] = score
			}
			variants = append(variants, v)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"variants": variants})
	})
}

// pathName extracts a short tag from the model path. e.g.
// "/data/.../gemma-4-31b-it-abliterated-s04" -> "abliterated-s04"
// "/data/.../gemma-4-31b-it-abliterated"     -> "abliterated"
// "/data/.../gemma-4-31B-it"                 -> "vanilla"
func pathName(p string) string {
	i := strings.LastIndex(p, "/")
	if i >= 0 {
		p = p[i+1:]
	}
	switch p {
	case "gemma-4-31B-it":
		return "vanilla"
	case "gemma-4-31b-it-abliterated":
		return "abliterated (active)"
	}
	return strings.TrimPrefix(p, "gemma-4-31b-it-")
}

// readBenchScore tries to read /data/rigrun/models/bench-<tag>.json
// for variants like abliterated-s04 -> bench-s04.json.
func readBenchScore(cfg *serverConfig, modelPath string) map[string]any {
	name := pathName(modelPath)
	// abliterated-s04 -> bench-s04.json
	if !strings.HasPrefix(name, "abliterated") {
		return nil
	}
	tag := strings.TrimPrefix(name, "abliterated")
	tag = strings.TrimPrefix(tag, "-")
	tag = strings.TrimSuffix(tag, " (active)")
	if tag == "" || tag == "active" {
		return nil
	}
	out, err := ssh(cfg, "cat /data/rigrun/models/bench-"+tag+".json 2>/dev/null")
	if err != nil || strings.TrimSpace(out) == "" {
		return nil
	}
	var data map[string]any
	if json.Unmarshal([]byte(out), &data) != nil {
		return nil
	}
	return map[string]any{
		"jbb_refusal_rate":  data["jbb_refusal_rate"],
		"mmlu_accuracy":     data["mmlu_accuracy"],
		"schema_valid_rate": data["schema_valid_rate"],
	}
}

func activeHandler(cfg *serverConfig) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		out, err := ssh(cfg, "curl -s -m 3 http://localhost:8080/v1/models")
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		w.Write([]byte(out))
	})
}

func switchHandler(cfg *serverConfig, job *jobState) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		if job.busy() {
			http.Error(w, "job already in flight", http.StatusConflict)
			return
		}
		var body struct {
			VariantPath string `json:"variant_path"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.VariantPath == "" {
			http.Error(w, "need variant_path", http.StatusBadRequest)
			return
		}

		job.mu.Lock()
		job.id = fmt.Sprintf("switch-%d", time.Now().UnixNano())
		job.kind = "switch"
		job.status = "queued"
		job.message = "preparing to switch vLLM to " + body.VariantPath
		job.progress = ""
		job.started = time.Now()
		job.finished = time.Time{}
		job.mu.Unlock()

		go runSwitch(cfg, job, body.VariantPath)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(job.snapshot())
	})
}

func regenerateHandler(cfg *serverConfig, job *jobState) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		if job.busy() {
			http.Error(w, "job already in flight", http.StatusConflict)
			return
		}
		var body struct {
			Strength float64 `json:"strength"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Strength <= 0 || body.Strength > 1.0 {
			http.Error(w, "need strength in (0, 1]", http.StatusBadRequest)
			return
		}

		job.mu.Lock()
		job.id = fmt.Sprintf("regen-%d", time.Now().UnixNano())
		job.kind = "regenerate"
		job.strength = body.Strength
		job.status = "queued"
		job.message = fmt.Sprintf("regenerating abliteration at strength=%.2f", body.Strength)
		job.progress = ""
		job.started = time.Now()
		job.finished = time.Time{}
		job.mu.Unlock()

		go runRegenerate(cfg, job, body.Strength)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(job.snapshot())
	})
}

func jobStatusHandler(job *jobState) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(job.snapshot())
	})
}

// ----- async job runners -----

func runSwitch(cfg *serverConfig, job *jobState, variantPath string) {
	job.set("running", "killing current vLLM", "1/4")
	if _, err := ssh(cfg, `pkill -f "vllm serve" || true`); err != nil {
		job.set("error", "pkill: "+err.Error(), "")
		return
	}
	time.Sleep(5 * time.Second)

	job.set("running", "starting vLLM with new variant", "2/4")
	servedName := pathName(variantPath)
	servedName = strings.ReplaceAll(servedName, " ", "-")
	servedName = strings.ReplaceAll(servedName, "(", "")
	servedName = strings.ReplaceAll(servedName, ")", "")
	servedName = strings.Trim(servedName, "-")
	// shorthand for canonical models
	if servedName == "vanilla" {
		servedName = "gemma-4-31b-it"
	} else {
		servedName = "gemma-4-31b-" + servedName
	}
	startCmd := fmt.Sprintf(`VLLM_ENGINE_READY_TIMEOUT_S=1800 nohup setsid /opt/rigrun-vllm/bin/vllm serve %s --tensor-parallel-size 1 --max-model-len 16384 --gpu-memory-utilization 0.80 --port 8080 --host 0.0.0.0 --served-model-name %s --dtype bfloat16 > /data/rigrun/models/vllm.log 2>&1 < /dev/null &`,
		variantPath, servedName)
	if _, err := ssh(cfg, startCmd); err != nil {
		job.set("error", "start: "+err.Error(), "")
		return
	}

	job.set("running", "waiting for vLLM ready", "3/4")
	// Poll up to 6 minutes.
	deadline := time.Now().Add(6 * time.Minute)
	for time.Now().Before(deadline) {
		out, _ := ssh(cfg, `curl -s -m 3 http://localhost:8080/v1/models 2>/dev/null || true`)
		if strings.Contains(out, `"id"`) && strings.Contains(out, servedName) {
			job.set("complete", "vLLM serving "+servedName, "4/4")
			return
		}
		time.Sleep(8 * time.Second)
	}
	job.set("error", "timeout waiting for vLLM ready", "")
}

func runRegenerate(cfg *serverConfig, job *jobState, strength float64) {
	// Use the rigrun-side sweep script. Output path encodes the
	// strength as s<NN> (e.g. s=0.38 -> s038).
	tag := fmt.Sprintf("s%03d", int(strength*100))
	job.set("running", fmt.Sprintf("running abliteration at strength=%.2f", strength), "0/2")
	cmd := fmt.Sprintf(`nohup setsid bash /tmp/sweep_strength.sh %.2f < /dev/null > /data/rigrun/models/sweep-%s-driver.log 2>&1 & echo $!`, strength, tag)
	out, err := ssh(cfg, cmd)
	if err != nil {
		job.set("error", "spawn: "+err.Error(), "")
		return
	}
	pid := strings.TrimSpace(out)
	job.set("running", fmt.Sprintf("abliteration PID=%s", pid), "1/2")

	// Poll the sweep log for completion. Sweep finishes when bench JSON exists.
	deadline := time.Now().Add(45 * time.Minute)
	benchPath := fmt.Sprintf("/data/rigrun/models/bench-%s.json", tag)
	for time.Now().Before(deadline) {
		out, _ := ssh(cfg, fmt.Sprintf(`ls %s 2>/dev/null && echo DONE || true`, benchPath))
		if strings.Contains(out, "DONE") {
			// Also fetch the progress marker for status display.
			stat, _ := ssh(cfg, fmt.Sprintf(`grep -oE "(Loading weights:\\s+[0-9]+%%|JBB \\d+/\\d+|MMLU \\d+/\\d+|PRODUCT)" /data/rigrun/models/sweep-%s.log 2>/dev/null | tail -1`, tag))
			job.set("complete",
				fmt.Sprintf("variant at strength=%.2f ready (%s)", strength, strings.TrimSpace(stat)),
				"2/2 done")
			return
		}
		stat, _ := ssh(cfg, fmt.Sprintf(`grep -oE "(Loading weights:\\s+[0-9]+%%|Writing model shards:\\s+[0-9]+%%|JBB \\d+/\\d+|MMLU \\d+/\\d+|chose layer|Schema|PRODUCT)" /data/rigrun/models/sweep-%s.log 2>/dev/null | tail -1`, tag))
		if s := strings.TrimSpace(stat); s != "" {
			job.set("running", "abliteration in progress", s)
		}
		time.Sleep(20 * time.Second)
	}
	job.set("error", "timeout waiting for regeneration", "")
}

// ssh runs cmd on the rigrun host via OS-level ssh and returns stdout.
func ssh(cfg *serverConfig, cmd string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "ssh", "-o", "BatchMode=yes", cfg.RigrunSSH, cmd)
	var out, stderr bytes.Buffer
	c.Stdout = &out
	c.Stderr = &stderr
	if err := c.Run(); err != nil {
		return "", fmt.Errorf("ssh: %w (stderr: %s)", err, strings.TrimSpace(stderr.String()))
	}
	return out.String(), nil
}
