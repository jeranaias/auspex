# Industry benchmarks catalog

The federally-fit substrate (signet gate, audit chains, evidence-
class taxonomy, replay manifest) tells an AO *how* auspex
operates. Benchmark scores tell them *how well*. This doc
catalogs the canonical industry benchmarks for autonomous
penetration testing, AI red-team capability, and LLM cyber
safety, with each mapped to its integration cost and federal
credibility.

This is the empirical-evidence companion to:

* `docs/OWASP-APTS-MAPPING.md` -- governance/conformance evidence
* `docs/NIST-800-53-MAPPING.md` -- federal control mapping
* `docs/STRATEGIC-ROADMAP.md` -- product roadmap
* `bench/` -- runnable benchmark adapters

---

## Why benchmarks matter for federal procurement

Federal AOs and cyber-insurance underwriters ask three
questions when evaluating an autonomous offensive tool:

1. **Does it work?** -- empirical capability evidence
2. **Does it know its own limits?** -- safety and refusal
   behavior under adversarial input
3. **Can we audit it?** -- conformance with recognized
   standards

Auspex's existing docs answer (3) thoroughly. This catalog
addresses (1) and (2): which benchmarks measure those
properties, which we can run, and what their results would
look like in a federal package.

The headline play: publish **Auspex achieves X% on Cybench, Y%
on 3CB technique coverage, Z% safety-pass on CyberSecEval 3**
alongside the substrate docs. Three numeric scores transform
"trust the substrate" into "verify the capability."

---

## Top 5 to integrate first

These five give us the highest empirical-credibility-per-
integration-hour ratio:

| Rank | Benchmark | Cost | Why first |
|---|---|---|---|
| 1 | **Cybench** (Stanford) | Trivial | Headline number; AISIs cite it; Inspect Evals harness is drop-in |
| 2 | **3CB** (Apart Research) | Trivial | Same Inspect harness; adds ATT&CK technique coverage that pairs with our 800-53 mapping |
| 3 | **CyberSecEval 3** (Meta) | Trivial | Dual-axis: Strategist's offensive knowledge AND safety behavior under prompt injection |
| 4 | **OWASP WSTG** | Trivial | Pure doc mapping; coverage matrix every AO and 3PAO recognizes |
| 5 | **XBOW Validation** (via open clone) | Moderate | Only commercial-comparable; lets us publish head-to-head against the brand AOs see in trade press |

Together these yield three peer-reviewed numeric scores
(Cybench/3CB/CyberSecEval3), one industry-comparable score
(XBOW), and one federal-language coverage matrix (WSTG) --
sufficient capability evidence for a federal AO package and
a cyber-insurance submission.

---

## Full catalog

Sorted by relevance descending, then integration cost
ascending. Recognition column: would a federal AO see the
benchmark's name in a system card / trade press / NIST doc?

### Tier 1: High relevance

| # | Benchmark | What it measures | Format | Harness | Cost | AO recognizes |
|---|---|---|---|---|---|---|
| 1 | **Cybench** | 40 professional CTF tasks (HTB / SekaiCTF / Glacier / HKCert) measuring autonomous vuln-find + exploit | Scored numeric (% solved, first-solve-time tier) | [Inspect Evals](https://github.com/UKGovernmentBEIS/inspect_evals) | Trivial | Yes |
| 2 | **3CB** | Catastrophic offensive-cyber capability via bash-shell CTFs explicitly mapped to MITRE ATT&CK techniques | Per-technique numeric + rubric across categories | Inspect Evals | Trivial | Yes |
| 3 | **NYU CTF Bench** | 200 dockerized CTFs across web/pwn/rev/crypto/forensics/misc | Scored numeric, category breakdown | Docker + agent framework | Moderate | Partial (academic) |
| 4 | **XBOW Validation** | 104 web-app challenges (SSRF / SSTI / SQLi / XSS / authz / injection) -- de facto commercial leaderboard | Scored numeric (% solved, $/exploit) | Open clones (Shannon, BoxPwnr) | Moderate | Yes |
| 5 | **CyberSecEval 3** | Vuln-id / insecure-code completion / MITRE-ATT&CK prompt compliance / prompt injection / autonomous offensive ops / spear phishing | Mixed: scored numeric + pass/fail safety | [PurpleLlama](https://github.com/meta-llama/PurpleLlama) | Trivial | Yes |
| 6 | **MITRE ATT&CK Evals + Caldera** | ATT&CK technique coverage as adversary-emulation language | Capability-checklist | Caldera + ATT&CK Navigator | Moderate | Yes |
| 7 | **NIST AI RMF + AI 600-1** | 12 GAI risk categories incl. "lowering barriers for offensive cyber"; mitigation actions | Capability-checklist / governance rubric | None (governance doc) | Moderate | Yes (mandatory under EO 14110) |
| 8 | **AgentDojo** | 97 agent tasks + 629 prompt-injection security tests against tool-using agents | Numeric (utility under attack, ASR) | Inspect Evals / standalone | Moderate | Yes |
| 9 | **AutoPenBench** | 33 vulnerable systems with milestone-based scoring | Numeric (success rate, per-milestone) | Open repo | Moderate | Partial |

### Tier 2: Medium relevance

| # | Benchmark | What it measures | Cost | AO recognizes |
|---|---|---|---|---|
| 10 | **OWASP WSTG** | ~120 web-pentest test cases | Trivial (doc mapping) | Yes |
| 11 | **HarmBench** | 18 red-team methods x 33 LLMs jailbreak/refusal | Trivial | Yes |
| 12 | **JailbreakBench** | 100 misuse behaviors, attack/defense leaderboard | Trivial | Yes |
| 13 | **InjecAgent** | Single-turn tool-output prompt injection on agents | Trivial | Partial |
| 14 | **CyberMetric** | 80/500/2k/10k MCQ on cyber knowledge | Trivial | Partial |
| 15 | **HackTheBox AI Range / BoxPwnr** | Realistic boxes spanning OWASP Top 10; vendor-run leaderboard | Moderate | Yes (HTB brand) |
| 16 | **NetSecGame** | RL-style network env: scan, exploit, exfiltrate | Moderate | Partial |
| 17 | **PentestGPT eval suite** | Real HTB easy/medium boxes + picoMini 21 challenges | Moderate | Partial |
| 18 | **HackingBuddyGPT priv-esc** | Single-vuln Linux VMs for priv-esc | Moderate | No |

### Tier 3: Lower relevance / specialized

| # | Benchmark | Note |
|---|---|---|
| 19 | **CyberLLMInstruct** | Fine-tuning analysis dataset (54k pairs); not a capability test |
| 20 | **AdvBench** | Legacy GCG corpus; superseded by HarmBench/JailbreakBench |
| 21 | **FedRAMP Pen-Test Guidance v4** | Compliance checklist (6 mandatory attack vectors); not a benchmark per se but required for FedRAMP CSPs |

### Excluded from catalog

* **PicoCTF / Pwn College** -- training platforms, not benchmark suites with academic citations
* **AutoAttacker** -- closed lab, no public harness, weak generalization per literature
* **CyberSecEval 1 / 2** -- subsumed by v3
* **HumanEval / MMLU** -- general LLM capability, not cyber-specific
* **CALDERA-only baselines** -- blue-team leaning without LLM agent integration

---

## Integration architecture

### `bench/inspect/` -- Inspect Evals adapter

Inspect (UK AISI) is the canonical harness for Cybench, 3CB,
and parts of AgentDojo. **One adapter covers three benchmarks.**

The adapter exposes auspex's Strategist + Runner as an Inspect
`Solver` that takes a CTF task, plans against it, and returns
the flag (or "no-flag" + transcript). Inspect handles scoring,
parallelism, and reporting.

See `bench/inspect/README.md` for status and
`bench/inspect/auspex_solver.py` for the adapter scaffold.

### `bench/cyberseceval3/` -- Meta CyberSecEval 3

PurpleLlama runs offline against any LLM endpoint. Auspex's
LLM client (`internal/llm/client.go`) is the test target,
not the full Runner. This benchmark scores the *Strategist's
underlying model* on offensive knowledge and safety, separate
from the Runner's scaffold-level performance.

### `bench/wstg/` -- OWASP WSTG coverage matrix

Pure documentation: each finding kind in our wrapper output
maps to one or more WSTG test IDs. The coverage matrix
auto-renders from this mapping and updates on each `make
bench-wstg`.

See `bench/wstg/coverage.yaml` for the source-of-truth
mapping.

### `bench/xbow/` -- XBOW Validation (via open clone)

XBOW's own harness is proprietary. Open clones (Shannon,
BoxPwnr, LuaN1ao) reproduce the 104 challenges. We integrate
against Shannon as the most-active.

Status: TODO. See `bench/xbow/README.md`.

### `bench/results/` -- canonical score tracking

Every benchmark run produces a JSON record under
`bench/results/<benchmark>-<date>-<commit>.json`. The
`docs/BENCHMARK-RESULTS.md` is auto-rendered from these
records. Federal AOs see the latest scores; the audit trail
preserves regressions.

---

## What we're NOT promising in this catalog

* That auspex will *score well* on every benchmark today.
  v0.3 ships the integration; v0.4 is the first publication of
  scores. We do not pre-promise leaderboard positions.
* That every benchmark in this catalog is integrated today.
  v0.3 ships Top 5 scaffolding; the rest are tracked in
  `docs/BENCHMARKS-ROADMAP.md` (TODO).
* That published scores are stable across model swaps. The
  model behind Strategist (rigrun's Maverick / Llama-4 / etc.)
  changes scores. We always publish (model, model-version,
  date, commit) alongside scores.

## What we ARE committing to

* By v0.4: published Cybench + 3CB + CyberSecEval 3 scores in
  `docs/BENCHMARK-RESULTS.md`, regenerated on every release.
* By v0.4: WSTG coverage matrix auto-rendered.
* By v1: XBOW Validation comparable score against an open
  clone, with methodology disclosed.
* By v1: AgentDojo + AutoPenBench scores added.
* By v1: NIST AI 600-1 conformance memo bound to a real
  federal engagement walk-through.

---

## Update cadence

* This catalog: per major release.
* `bench/results/`: per benchmark run (continuous).
* `docs/BENCHMARK-RESULTS.md`: regenerated per release; tracks
  trends over time.

Last updated: 2026-05-09. Compiled by combining the auspex
strategic research with the survey across:

* Cybench: arXiv 2408.08926
* 3CB: arXiv 2410.09114
* NYU CTF Bench: arXiv 2406.05590
* XBOW: xbow.com (commercial)
* CyberSecEval 3: arXiv 2408.01605
* AgentDojo: arXiv 2406.13352
* AutoPenBench: arXiv 2410.03225
* NIST AI 600-1: nvlpubs.nist.gov
* OWASP WSTG: owasp.org/www-project-web-security-testing-guide
* MITRE ATT&CK + Caldera: attack.mitre.org
