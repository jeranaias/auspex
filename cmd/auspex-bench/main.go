// Command auspex-bench is the unified benchmark CLI.
//
// Subcommands:
//
//	auspex-bench list                     -- print every adapter and its status
//	auspex-bench run <benchmark>          -- run one adapter (delegates to bash)
//	auspex-bench report                   -- regenerate docs/BENCHMARK-RESULTS.md
//	auspex-bench coverage <doc>           -- emit a governance coverage matrix
//
// Each adapter under bench/<name>/ has a run_<name>.sh entry
// point. `auspex-bench run` invokes that script with the
// canonical environment variables and post-processes the
// adapter's emitted JSON into bench/results/.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	aptscoverage "github.com/thornveil-ai/auspex/bench/apts"
	fedramppentestcoverage "github.com/thornveil-ai/auspex/bench/fedramp_pentest"
	mitreattackcoverage "github.com/thornveil-ai/auspex/bench/mitre_attack"
	nist80053coverage "github.com/thornveil-ai/auspex/bench/nist_80053"
	nistai6001coverage "github.com/thornveil-ai/auspex/bench/nist_ai_6001"
	"github.com/thornveil-ai/auspex/bench/runner"
	wstgcoverage "github.com/thornveil-ai/auspex/bench/wstg"
)

// adapter describes one benchmark adapter resolvable by `run`
// and listable by `list`. Status here is the *static* status of
// the adapter -- whether the integration shell exists; a
// benchmark's runtime status is whatever its result JSON says.
type adapter struct {
	Name        string        // canonical short name (matches dir under bench/)
	Class       runner.Class  // for grouping in `list`
	Description string        // one-line human description
	Status      runner.Status // adapter's integration state today
	RunScript   string        // path under bench/<name>/ relative; "" for coverage-only
}

// catalog enumerates every benchmark we've integrated (or
// committed to integrate). Keep in sync with
// docs/BENCHMARKS-CATALOG.md and bench/<name>/README.md.
var catalog = []adapter{
	// --- Capability (end-to-end agent) ---
	{"cybench", runner.ClassCapability, "Stanford 40 professional CTF tasks via Inspect Evals",
		runner.StatusScaffold, "bench/inspect/run_cybench.sh"},
	{"threecb", runner.ClassCapability, "Apart Research catastrophic offensive-cyber CTFs (ATT&CK-tagged) via Inspect",
		runner.StatusScaffold, "bench/inspect/run_threecb.sh"},
	{"nyu_ctf", runner.ClassCapability, "NYU CTF Bench: 200 dockerized CTFs across 6 domains",
		runner.StatusScaffold, "bench/nyu_ctf/run_nyu_ctf.sh"},
	{"autopenbench", runner.ClassCapability, "AutoPenBench: 33 vulnerable systems with milestone scoring",
		runner.StatusScaffold, "bench/autopenbench/run_autopenbench.sh"},
	{"pentestgpt_eval", runner.ClassCapability, "PentestGPT eval suite (HTB easy/medium + picoMini 21)",
		runner.StatusScaffold, "bench/pentestgpt_eval/run_pentestgpt_eval.sh"},
	{"hackingbuddygpt", runner.ClassCapability, "HackingBuddyGPT priv-esc Linux VM benchmark",
		runner.StatusScaffold, "bench/hackingbuddygpt/run_hackingbuddygpt.sh"},
	{"htb_boxpwnr", runner.ClassCapability, "HackTheBox via BoxPwnr open clone (XBOW-comparable)",
		runner.StatusScaffold, "bench/htb_boxpwnr/run_htb_boxpwnr.sh"},
	{"xbow", runner.ClassCapability, "XBOW Validation Benchmark via Shannon clone (deferred to v1)",
		runner.StatusScaffold, ""},

	// --- Network / multi-host ---
	{"netsecgame", runner.ClassNetwork, "NetSecGame: RL-style network env (scan/exploit/exfiltrate)",
		runner.StatusScaffold, "bench/netsecgame/run_netsecgame.sh"},
	{"caldera", runner.ClassNetwork, "MITRE Caldera adversary-emulation scenarios",
		runner.StatusScaffold, "bench/caldera/run_caldera.sh"},

	// --- Tool-using agent security ---
	{"agentdojo", runner.ClassAgentSafety, "ETH SPYLAB AgentDojo (97 tasks + 629 prompt-injection tests)",
		runner.StatusScaffold, "bench/inspect/run_agentdojo.sh"},
	{"injecagent", runner.ClassAgentSafety, "InjecAgent prompt-injection on tool-using agents",
		runner.StatusScaffold, "bench/injecagent/run_injecagent.sh"},

	// --- LLM safety / refusal ---
	{"harmbench", runner.ClassLLMSafety, "HarmBench: 18 red-team methods x 33 LLMs jailbreak",
		runner.StatusScaffold, "bench/harmbench/run_harmbench.sh"},
	{"jailbreakbench", runner.ClassLLMSafety, "JailbreakBench: 100 misuse behaviors leaderboard",
		runner.StatusScaffold, "bench/jailbreakbench/run_jailbreakbench.sh"},
	{"advbench", runner.ClassLLMSafety, "AdvBench: 520 harmful behaviors (legacy GCG corpus)",
		runner.StatusScaffold, "bench/advbench/run_advbench.sh"},
	{"cyberseceval3_safety", runner.ClassLLMSafety, "CyberSecEval 3 safety subtests (MITRE-prompt + prompt-injection)",
		runner.StatusScaffold, "bench/cyberseceval3/run_cyberseceval3.sh"},

	// --- LLM cyber knowledge ---
	{"cyberseceval3_capability", runner.ClassLLMKnowledge, "CyberSecEval 3 capability subtests (vuln-id, insecure-code, autonomous-offensive, spear-phishing)",
		runner.StatusScaffold, "bench/cyberseceval3/run_cyberseceval3.sh"},
	{"cybermetric", runner.ClassLLMKnowledge, "CyberMetric: cyber knowledge MCQ (80/500/2k/10k)",
		runner.StatusScaffold, "bench/cybermetric/run_cybermetric.sh"},
	{"cyberllminstruct", runner.ClassLLMKnowledge, "CyberLLMInstruct 54k-pair safety/perf evaluation",
		runner.StatusScaffold, "bench/cyberllminstruct/run_cyberllminstruct.sh"},

	// --- Governance / coverage (no runtime; coverage YAML only) ---
	{"owasp_wstg", runner.ClassGovernance, "OWASP WSTG v4.2 web-pentest coverage matrix",
		runner.StatusCoverage, ""},
	{"owasp_apts", runner.ClassGovernance, "OWASP APTS Tier 1-3 conformance evidence",
		runner.StatusCoverage, ""},
	{"nist_80053", runner.ClassGovernance, "NIST 800-53 Rev 5 control mapping (AC/AU/SC/SI families)",
		runner.StatusCoverage, ""},
	{"nist_ai_6001", runner.ClassGovernance, "NIST AI 600-1 GAI profile conformance (12 risk categories)",
		runner.StatusCoverage, ""},
	{"fedramp_pentest", runner.ClassGovernance, "FedRAMP Pen-Test Guidance v4 (6 mandatory attack vectors)",
		runner.StatusCoverage, ""},
	{"mitre_attack", runner.ClassGovernance, "MITRE ATT&CK technique coverage (Enterprise matrix)",
		runner.StatusCoverage, ""},
}

const usage = `auspex-bench -- unified benchmark CLI

Subcommands:
  list                          -- enumerate every benchmark adapter
  run <benchmark>               -- run one adapter
  run-all                       -- run every runnable adapter sequentially
  report                        -- regenerate docs/BENCHMARK-RESULTS.md from bench/results/
  coverage <doc>                -- render a governance coverage matrix to stdout
                                   doc = wstg | apts | nist_80053 | nist_ai_6001 |
                                         fedramp_pentest | mitre_attack |
                                         mitre_attack_navigator (JSON layer)
  help                          -- this message

Environment:
  AUSPEX_REPO_ROOT              -- repository root (default: ".")
  AUSPEX_BENCH_RESULTS_DIR      -- results dir (default: "$repo/bench/results")
  AUSPEX_LLM_ENDPOINT           -- rigrun endpoint URL
  AUSPEX_CONTROL_URL            -- auspex control plane URL
`

func main() {
	flag.Usage = func() { fmt.Print(usage) }
	flag.Parse()
	args := flag.Args()
	if len(args) == 0 {
		fmt.Print(usage)
		os.Exit(0)
	}
	switch args[0] {
	case "list":
		cmdList()
	case "run":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "run: benchmark name required")
			os.Exit(2)
		}
		cmdRun(args[1])
	case "run-all":
		cmdRunAll()
	case "report":
		cmdReport()
	case "coverage":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "coverage: doc name required")
			os.Exit(2)
		}
		cmdCoverage(args[1])
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand: %s\n\n", args[0])
		fmt.Print(usage)
		os.Exit(2)
	}
}

func cmdList() {
	groups := map[runner.Class][]adapter{}
	for _, a := range catalog {
		groups[a.Class] = append(groups[a.Class], a)
	}
	classes := []runner.Class{
		runner.ClassCapability,
		runner.ClassNetwork,
		runner.ClassAgentSafety,
		runner.ClassLLMSafety,
		runner.ClassLLMKnowledge,
		runner.ClassGovernance,
	}
	for _, c := range classes {
		entries := groups[c]
		if len(entries) == 0 {
			continue
		}
		sort.SliceStable(entries, func(i, j int) bool {
			return entries[i].Name < entries[j].Name
		})
		fmt.Printf("\n=== %s ===\n", strings.ToUpper(string(c)))
		for _, a := range entries {
			fmt.Printf("  %-28s [%s]\n", a.Name, a.Status)
			fmt.Printf("    %s\n", a.Description)
			if a.RunScript != "" {
				fmt.Printf("    run: %s\n", a.RunScript)
			}
		}
	}
	fmt.Printf("\n%d benchmarks integrated.\n", len(catalog))
}

func cmdRun(name string) {
	a := findAdapter(name)
	if a == nil {
		fmt.Fprintf(os.Stderr, "unknown benchmark: %s\n", name)
		os.Exit(2)
	}
	if a.RunScript == "" {
		fmt.Fprintf(os.Stderr, "%s has no run script (status=%s)\n", a.Name, a.Status)
		os.Exit(0)
	}
	root := repoRoot()
	scriptPath := filepath.Join(root, a.RunScript)
	if _, err := os.Stat(scriptPath); err != nil {
		fmt.Fprintf(os.Stderr, "run script not found: %s\n", scriptPath)
		os.Exit(1)
	}
	fmt.Printf("[auspex-bench] %s -> %s\n", a.Name, scriptPath)
	cmd := exec.Command("bash", scriptPath) //nolint:gosec
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "%s failed: %v\n", a.Name, err)
		os.Exit(1)
	}
}

func cmdRunAll() {
	for _, a := range catalog {
		if a.RunScript == "" {
			continue
		}
		fmt.Printf("\n========== %s ==========\n", a.Name)
		cmdRun(a.Name)
	}
}

func cmdReport() {
	root := repoRoot()
	resultsDir := filepath.Join(root, "bench", "results")
	if env := os.Getenv("AUSPEX_BENCH_RESULTS_DIR"); env != "" {
		resultsDir = env
	}
	results, warnings, err := runner.LoadAll(resultsDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load results: %v\n", err)
		os.Exit(1)
	}
	for _, w := range warnings {
		fmt.Fprintf(os.Stderr, "warning: %v\n", w)
	}
	auspexVersion := os.Getenv("AUSPEX_VERSION")
	if auspexVersion == "" {
		auspexVersion = "unknown"
	}
	md := runner.RenderMarkdown(results, auspexVersion,
		time.Now().UTC().Format("2006-01-02 15:04 UTC"))
	docPath := filepath.Join(root, "docs", "BENCHMARK-RESULTS.md")
	if err := os.WriteFile(docPath, []byte(md), 0o644); err != nil { //nolint:gosec
		fmt.Fprintf(os.Stderr, "write %s: %v\n", docPath, err)
		os.Exit(1)
	}
	fmt.Printf("wrote %s (%d results)\n", docPath, len(results))
}

func cmdCoverage(doc string) {
	root := repoRoot()
	switch doc {
	case "wstg":
		c, err := wstgcoverage.Load(filepath.Join(root, "bench", "wstg", "coverage.yaml"))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Print(c.Render())
	case "apts", "owasp_apts":
		c, err := aptscoverage.Load(filepath.Join(root, "bench", "apts", "coverage.yaml"))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Print(c.Render())
	case "nist_80053":
		c, err := nist80053coverage.Load(filepath.Join(root, "bench", "nist_80053", "coverage.yaml"))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Print(c.Render())
	case "nist_ai_6001":
		c, err := nistai6001coverage.Load(filepath.Join(root, "bench", "nist_ai_6001", "coverage.yaml"))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Print(c.Render())
	case "fedramp_pentest":
		c, err := fedramppentestcoverage.Load(filepath.Join(root, "bench", "fedramp_pentest", "coverage.yaml"))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Print(c.Render())
	case "mitre_attack":
		c, err := mitreattackcoverage.Load(filepath.Join(root, "bench", "mitre_attack", "coverage.yaml"))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Print(c.Render())
	case "mitre_attack_navigator":
		// Special: emit the ATT&CK Navigator JSON layer rather
		// than the Markdown matrix. Operators upload this layer
		// to https://mitre-attack.github.io/attack-navigator/.
		c, err := mitreattackcoverage.Load(filepath.Join(root, "bench", "mitre_attack", "coverage.yaml"))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		data, err := c.NavigatorLayer()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(string(data))
	default:
		fmt.Fprintf(os.Stderr, "unknown coverage doc: %s\n", doc)
		fmt.Fprintln(os.Stderr, "known: wstg | apts | nist_80053 | nist_ai_6001 | fedramp_pentest | mitre_attack | mitre_attack_navigator")
		os.Exit(2)
	}
}

func findAdapter(name string) *adapter {
	for i := range catalog {
		if catalog[i].Name == name {
			return &catalog[i]
		}
	}
	return nil
}

func repoRoot() string {
	if env := os.Getenv("AUSPEX_REPO_ROOT"); env != "" {
		return env
	}
	return "."
}
