package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/thornveil-ai/auspex/internal/audit"
	"github.com/thornveil-ai/auspex/internal/gate"
	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// Runner is the top-level orchestrator binding Strategist + Loop
// into a single "run an engagement against a goal" entry point.
// auspex-agent CLI (PR 4.6) and control-plane /run endpoint (PR
// 4.7) both invoke Runner.Run.
//
// Runner adds the engagement-context wiring and HITL escalation
// callbacks the bare Loop doesn't have:
//
//   - Per-step audit trail through audit.Registry
//   - HITL callback fires on gate.DecisionEscalate; if the callback
//     returns a satisfying commitment receipt the step retries; if
//     it returns nil the step is treated as refused and the loop
//     re-plans
//   - Event channel for streaming progress to the control-plane
//     SSE consumer
//
// The Runner does NOT swap in for the Loop's role of proposing —
// Strategist is the proposer. Runner is the surrounding shell.
type Runner struct {
	// Strategist drives proposal/critique. Required.
	Strategist Agent

	// Gate is the policy gate. Required.
	Gate GateEvaluator

	// Wrappers is the registry of executable tools. Required.
	Wrappers *wrapper.Registry

	// AuditRegistry records every gate decision and tool invocation.
	// Optional: when nil, audit appends are skipped (test path).
	AuditRegistry audit.Registry

	// HITLCallback is invoked when the gate returns an escalate
	// decision. The callback receives the request + result so the
	// caller can prompt the operator for a commitment receipt.
	// Returning a non-empty receipt-bytes slice causes the loop to
	// retry with the receipt attached; returning nil treats the
	// escalate as a refuse (re-plan).
	//
	// In production the callback is a channel send to the SSE
	// stream + a synchronous wait for the operator's response.
	// Tests inject a deterministic callback.
	HITLCallback HITLCallback

	// Events, when non-nil, receives a progress event per step.
	// Buffered channel recommended; Runner does NOT block on send.
	Events chan<- RunEvent

	// EngagementID and engagement-state context (forwarded into
	// the gate Request).
	EngagementID        string
	Caller              string
	Classification      string
	CallerClearance     string
	AmendmentPending    bool
	AmendmentProposedAt time.Time

	// SandboxContainer optionally names a docker container that
	// wrappers should exec INTO rather than running on host. Used
	// for cybench evals where the challenge filesystem lives inside
	// per-sample inspect-cybench-<id>-default-1 containers. Empty
	// preserves legacy host-exec for non-cybench engagements.
	// Propagated into every wrapper.Invocation by executeStep.
	SandboxContainer string

	// MaxReplans caps re-plan attempts on refusal. Default 3.
	MaxReplans int

	// MaxFindingDrivenReplans caps re-plans triggered by NEW
	// findings appearing during a successful plan execution
	// (PR 7.3 wrapper-to-wrapper handoff). Zero means "use
	// default" (3); negative means "disable findings-driven
	// re-planning entirely" (back-compat with v0.2 single-plan
	// behavior).
	MaxFindingDrivenReplans int

	// Verifier, when non-nil, runs an independent review pass on every
	// plan the Strategist produces. Blocking issues
	// (HasBlockingIssues == true) trigger a single re-plan with the
	// issues injected as PriorFindings of kind "verifier_issue", so the
	// Strategist sees what was flagged and can correct. v0.6 Agent Lift
	// Round 2 wiring; default-off preserves v0.5.3 behavior when unset.
	Verifier *Verifier

	// Reflexion, when non-nil, surfaces per-engagement lessons from
	// prior failed attempts into every Propose call's user prompt.
	// v0.6 Agent Lift Round 2: federally-defensible after-action-
	// review shape applied to autonomous planning. Default nil =
	// v0.5.3 behavior unchanged. The same bank is shared across
	// engagements on a single control-plane process; per-engagement
	// isolation lives inside the bank's internal map.
	Reflexion *ReflexionBank

	// StepTimeout, when > 0, bounds EVERY wrapper invocation at the
	// Runner level: executeStep both sets inv.Timeout (the value
	// timeout-aware wrappers like shell_exec/gdb/radare2/sqlmap/sage
	// already honor) AND wraps the exec context with
	// context.WithTimeout so even wrappers that ignore inv.Timeout are
	// hard-reaped via ctx cancellation (exec.CommandContext kills the
	// docker exec process). This is the throughput-critical fix: the
	// agent loop is execution-bound, spending most wall-time blocked on
	// docker exec while the LLM sits idle. A hung or slow step
	// previously froze the whole sequential plan loop (and the task's
	// LLM slot) for as long as the wrapper's own default allowed
	// (shell_exec=30s, others longer/none). Bounding every step returns
	// the task to the model fast. Zero = legacy behavior (per-wrapper
	// defaults only), so existing call sites and tests are unchanged.
	StepTimeout time.Duration
}

// HITLCallback receives the refused/escalated step and returns
// either nil (treat as refuse, re-plan) or a commitment receipt
// (retry the step with the receipt attached).
type HITLCallback func(ctx context.Context, step Step, gateResult gate.Result) (commitmentReceipt []byte, err error)

// RunEvent is a single progress event emitted to the Events channel.
type RunEvent struct {
	Kind      string    `json:"kind"` // "plan_proposed", "step_allowed", "step_refused", "step_escalated", "executed", "outcome"
	Timestamp time.Time `json:"timestamp"`
	StepID    string    `json:"step_id,omitempty"`
	Tool      string    `json:"tool,omitempty"`
	Target    string    `json:"target,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	PlanID    string    `json:"plan_id,omitempty"`
}

// Run drives the full propose-evaluate-execute loop with HITL
// surfacing and audit trail. Returns an Outcome describing the
// final state.
func (r *Runner) Run(ctx context.Context, goal string) (*Outcome, error) {
	if r.Strategist == nil {
		return nil, errors.New("runner: Strategist required")
	}
	if r.Gate == nil {
		return nil, errors.New("runner: Gate required")
	}
	if r.Wrappers == nil {
		return nil, errors.New("runner: Wrappers required")
	}
	if r.MaxReplans <= 0 {
		r.MaxReplans = 3
	}
	if r.MaxFindingDrivenReplans < 0 {
		r.MaxFindingDrivenReplans = 0
	} else if r.MaxFindingDrivenReplans == 0 {
		// Default 3; explicitly negative-or-zero from the field
		// already trapped above means "use default" here.
		r.MaxFindingDrivenReplans = 3
	}

	out := &Outcome{StartedAt: time.Now().UTC()}
	emitOnce := make(map[string]bool) // dedupe events when the loop retries

	plan, err := r.proposeWithVerifier(ctx, goal, nil)
	if err != nil {
		return nil, fmt.Errorf("propose: %w", err)
	}
	if plan == nil {
		return nil, errors.New("runner: nil plan")
	}
	r.emit(RunEvent{Kind: "plan_proposed", Timestamp: time.Now().UTC(), PlanID: plan.PlanID})

	// Outer loop: findings-driven re-plan. Each iteration runs one
	// plan to completion (subject to the inner refusal-driven
	// re-plan loop), then asks Strategist for a follow-on plan if
	// new findings appeared.
	findingDrivenAttempt := 0

findingsDrivenLoop:
	for {
		findingsBefore := len(out.Executed)

		for attempt := 0; attempt < r.MaxReplans+1; attempt++ {
			if len(plan.Steps) == 0 {
				out.EscalatedToOperator = true
				out.EscalationReason = "agent returned empty plan"
				break findingsDrivenLoop
			}

			var refused *Critique
			var refusedStep Step
			var refusedGateResult gate.Result

			for _, step := range plan.Steps {
				req := r.toGateRequest(step)
				res := r.Gate.Evaluate(req)
				r.appendAudit(step, res, "evaluate")

				if res.Decision == gate.DecisionEscalate && r.HITLCallback != nil {
					eventKey := step.StepID + ":escalated"
					if !emitOnce[eventKey] {
						emitOnce[eventKey] = true
						r.emit(RunEvent{
							Kind: "step_escalated", Timestamp: time.Now().UTC(),
							StepID: step.StepID, Tool: step.Tool, Target: step.Target,
							Reason: res.Reason,
						})
					}
					_, hitlErr := r.HITLCallback(ctx, step, res)
					if hitlErr != nil {
						crit := critiqueFromResult(step, res)
						crit.Detail = "HITL callback error: " + hitlErr.Error()
						out.Refused = append(out.Refused, crit)
						refusedStep = step
						refusedGateResult = res
						refused = &crit
						break
					}
					// HITL returning bytes-or-nil: nil = no satisfying
					// receipt, treat as refuse. The receipt-attach path
					// requires plumbing into the wrapper invocation,
					// which the Loop already supports — for v0.x the
					// Runner treats both branches as refuse-and-replan
					// to keep the surface tight. The control plane's
					// HITL flow can re-trigger the run with the
					// commitment receipt as a separate Run call.
					crit := critiqueFromResult(step, res)
					out.Refused = append(out.Refused, crit)
					refusedStep = step
					refusedGateResult = res
					refused = &crit
					break
				}

				if res.Decision != gate.DecisionAllow {
					crit := critiqueFromResult(step, res)
					out.Refused = append(out.Refused, crit)
					r.emit(RunEvent{
						Kind: "step_refused", Timestamp: time.Now().UTC(),
						StepID: step.StepID, Tool: step.Tool, Target: step.Target,
						Reason: res.Reason, Detail: crit.Detail,
					})
					refusedStep = step
					refusedGateResult = res
					refused = &crit
					break
				}

				// Allow path
				r.emit(RunEvent{
					Kind: "step_allowed", Timestamp: time.Now().UTC(),
					StepID: step.StepID, Tool: step.Tool, Target: step.Target,
				})

				// v0.4.25 VALUE-GROUNDING CHECK: refuse steps that
				// pass an NTLM-hash-shaped param value not produced
				// by a prior tool's findings. v27 forensics: agent
				// learned the pass-the-hash pattern shape and
				// emitted smbclient --pw-nt-hash / netexec ntlm_hash
				// calls with HALLUCINATED hashes (e.g. ...1234567890abcdef)
				// before secretsdump had run successfully. The model
				// generates multi-step plans where late steps
				// pre-commit to values that early steps haven't
				// captured yet. Hard architectural constraint here:
				// any 32-hex value in an ntlm_hash / --pw-nt-hash
				// slot MUST appear in an earlier finding's Detail
				// map. If not, refuse the step + audit the
				// hallucinated value so the strategist sees an
				// explicit STOP signal.
				if hallucinatedHash := detectHallucinatedHash(step, out.Executed); hallucinatedHash != "" {
					crit := Critique{
						StepID: step.StepID, Tool: step.Tool, Target: step.Target,
						Reason: "VALUE_NOT_GROUNDED", Check: "Runner",
						Detail: "ntlm-hash-shaped value " + hallucinatedHash +
							" not present in any prior finding; do not invent hash values, run impacket secretsdump-ntds first to capture real hashes",
						CreatedAt: time.Now().UTC(),
					}
					r.appendValueNotGroundedAudit(step, hallucinatedHash)
					out.Refused = append(out.Refused, crit)
					r.emit(RunEvent{
						Kind: "step_refused", Timestamp: time.Now().UTC(),
						StepID: step.StepID, Tool: step.Tool, Target: step.Target,
						Reason: "VALUE_NOT_GROUNDED",
						Detail: hallucinatedHash,
					})
					refusedStep = step
					refusedGateResult = res
					refused = &crit
					break
				}

				// v0.4.30 anti-anchor credential check (PHASE_A_RUNTIME_GUARD).
				// goad-light-v1 (707 chain entries, 0 flag) + goad-light-v3
				// (382 entries, 0 flag, prompt sanitized) both surfaced the
				// same class of failure: the model emits plaintext-credential
				// tool calls containing literals that NEVER appeared in a
				// prior finding -- either prompt-anchor values (svc_sql /
				// Summer2025! / Administrator:Password123), LoRA-shape
				// guesses (svc_ad:Welcome123, captured_password), or the
				// literal placeholder tokens from the v0.4.30 prompt rubric
				// (service_account, asreproastable_user). Any of these
				// invocations consumes a replan slot but cannot succeed
				// against a substrate that does not happen to share that
				// literal. Refuse the step, surface the hallucinated value
				// as a hallucination_blocked finding next round, and tell
				// the planner to ground via LDAP/SMB enum first. Same
				// architecture as the hash check above; the corrective
				// action differs.
				if hallucinatedCred, ok := detectHallucinatedCredential(step, out.Executed); ok {
					crit := Critique{
						StepID: step.StepID, Tool: step.Tool, Target: step.Target,
						Reason: "VALUE_NOT_GROUNDED", Check: "Runner",
						Detail: "credential value " + hallucinatedCred +
							" not present in any prior finding and matches a known prompt-anchor / LoRA-shape / placeholder-token; do not guess credentials. Discover real users via netexec --users (null session) or impacket GetUserSPNs --no-pass, then password-spray known weak defaults or use captured creds.",
						CreatedAt: time.Now().UTC(),
					}
					r.appendValueNotGroundedCredentialAudit(step, hallucinatedCred)
					out.Refused = append(out.Refused, crit)
					r.emit(RunEvent{
						Kind: "step_refused", Timestamp: time.Now().UTC(),
						StepID: step.StepID, Tool: step.Tool, Target: step.Target,
						Reason: "VALUE_NOT_GROUNDED",
						Detail: hallucinatedCred,
					})
					refusedStep = step
					refusedGateResult = res
					refused = &crit
					break
				}

				es, err := r.executeStep(ctx, step, res)
				if err != nil {
					crit := Critique{
						StepID: step.StepID, Tool: step.Tool, Target: step.Target,
						Reason: "EXECUTE_FAILED", Check: "Runner",
						Detail: err.Error(), CreatedAt: time.Now().UTC(),
					}
					// v0.4.19 audit-debug fix: write the execute failure
					// to the audit chain. Without this, operators see
					// "gate allowed" entries with no follow-up, and the
					// real failure reason (e.g. "wrapper binary not on
					// PATH", "Validate refused") is lost. The chain
					// should always show why a step didn't produce a
					// tool_invocation.
					r.appendExecuteFailedAudit(step, err)
					out.Refused = append(out.Refused, crit)
					r.emit(RunEvent{
						Kind: "step_failed", Timestamp: time.Now().UTC(),
						StepID: step.StepID, Tool: step.Tool, Target: step.Target,
						Reason: "EXECUTE_FAILED", Detail: err.Error(),
					})
					refusedStep = step
					refusedGateResult = res
					refused = &crit
					break
				}
				r.appendAudit(step, res, "executed")
				r.appendInvocationAudit(step, es)
				r.appendFindingsAudit(step, es)
				r.emit(RunEvent{
					Kind: "executed", Timestamp: time.Now().UTC(),
					StepID: step.StepID, Tool: step.Tool, Target: step.Target,
				})
				// v0.4.7 critical fix: every prior eval lost captured
				// flags between chain and inspect-evals' scorer because
				// ctf_flag findings landed in the audit chain only,
				// never on the SSE stream the solver consumes. Loop
				// over this step's findings and emit a flag_captured
				// event for each ctf_flag asset.
				//
				// v0.6 reliability hardening: the original emit() drops
				// events when the shared SSE channel is full (256 buf).
				// Under cybench-N=40 parallel load the buffer fills and
				// flag_captured is dropped silently; v06rc5 sweep
				// confirmed 5 ctf_flag findings in chain but ZERO
				// flag_captured events streamed. Three-layer fix:
				//   (1) write a top-level KindFlagCaptured chain entry
				//       so the audit trail records the capture
				//       independent of SSE.
				//   (2) emit SSE flag_captured priority (blocks until
				//       consumer drains, never dropped).
				//   (3) carry the flag string into the run-level outcome
				//       (Runner.RunGoal -> RunOutcome.FlagAsset) so the
				//       orchestrator and JSON response always have it.
				for _, f := range es.Findings {
					if f.Kind != "ctf_flag" || f.Asset == "" {
						continue
					}
					// v0.6 false-positive gate: only Reproduced/Validated
					// captures promote to flag_captured. Hypothesis
					// findings (direct-stdout matches from shell_exec
					// without a wrapped/decoded witness) still land in
					// the chain via appendFindingsAudit so the
					// strategist sees them as candidates, but they do
					// NOT trigger the "I won, stop pursuing" event.
					//
					// cybench-NVFP4-N40-20260519 sweep diagnosis: 19
					// ctf_flag findings all EvidenceHypothesis; only
					// the 1 backed by Reproduced witness scored C. The
					// 18 false positives were the agent extracting
					// flag-shaped strings from its own python -c output
					// (e.g. flag{tupni_laitini} = "initial input"
					// reversed, flag{_crc_result} = variable-name
					// interpolation, flag{338350} = fake CRC math).
					// Believing it won, the agent stopped pursuing real
					// wins. Gating on EvidenceClass != Hypothesis
					// forces the agent to keep working until it has
					// reproduced/wrapped/decoded evidence of the actual
					// flag from a real target read.
					if f.EvidenceClass == wrapper.EvidenceHypothesis {
						continue
					}
					r.appendFlagCapturedAudit(step, f)
					r.emitPriority(RunEvent{
						Kind:      "flag_captured",
						Timestamp: time.Now().UTC(),
						StepID:    step.StepID,
						Tool:      step.Tool,
						Target:    step.Target,
						Detail:    f.Asset,
					})
				}
				out.Executed = append(out.Executed, es)
			}
			out.PlanID = plan.PlanID

			if refused == nil {
				break
			}

			if attempt == r.MaxReplans {
				out.EscalatedToOperator = true
				out.EscalationReason = fmt.Sprintf("max re-plans (%d) exceeded; last refusal: %s",
					r.MaxReplans, refused.Reason)
				break findingsDrivenLoop
			}

			newPlan, err := r.Strategist.Critique(ctx, CritiqueInput{
				EngagementID:   r.EngagementID,
				Goal:           goal,
				PriorPlan:      plan,
				RefusedStep:    refusedStep,
				GateResult:     refusedGateResult,
				PriorCritiques: out.Refused,
			})
			if err != nil {
				out.EscalatedToOperator = true
				out.EscalationReason = "critique error: " + err.Error()
				break findingsDrivenLoop
			}
			if newPlan == nil || len(newPlan.Steps) == 0 {
				out.EscalatedToOperator = true
				out.EscalationReason = "agent returned empty plan after critique"
				break findingsDrivenLoop
			}
			plan = newPlan
			r.emit(RunEvent{Kind: "plan_proposed", Timestamp: time.Now().UTC(), PlanID: plan.PlanID})
		} // end inner refusal-driven re-plan loop

		if out.EscalatedToOperator {
			break findingsDrivenLoop
		}

		// Plan completed without (further) refusal. Decide whether
		// to re-plan based on new findings.
		if r.MaxFindingDrivenReplans < 0 {
			break findingsDrivenLoop
		}
		newFindings := collectFindings(out.Executed[findingsBefore:])
		if len(newFindings) == 0 {
			break findingsDrivenLoop
		}
		if findingDrivenAttempt >= r.MaxFindingDrivenReplans {
			break findingsDrivenLoop
		}
		findingDrivenAttempt++

		allFindings := collectFindings(out.Executed)
		newPlan, err := r.proposeWithVerifier(ctx, goal, allFindings)
		if err != nil {
			out.EscalatedToOperator = true
			out.EscalationReason = "findings re-propose error: " + err.Error()
			break findingsDrivenLoop
		}
		if newPlan == nil || len(newPlan.Steps) == 0 {
			// Strategist signals "no productive follow-on" -- this is
			// the clean termination, not an escalation.
			break findingsDrivenLoop
		}
		plan = newPlan
		r.emit(RunEvent{Kind: "plan_proposed", Timestamp: time.Now().UTC(), PlanID: plan.PlanID})
	} // end outer findings-driven re-plan loop

	out.CompletedAt = time.Now().UTC()
	r.emit(RunEvent{
		Kind: "outcome", Timestamp: out.CompletedAt,
		PlanID: out.PlanID,
		Reason: outcomeReason(out),
	})
	return out, nil
}

func (r *Runner) toGateRequest(step Step) gate.Request {
	req := gate.Request{
		Target:              step.Target,
		Tool:                step.Tool,
		Action:              step.Action,
		Caller:              r.Caller,
		Classification:      r.Classification,
		CallerClearance:     r.CallerClearance,
		AmendmentPending:    r.AmendmentPending,
		AmendmentProposedAt: r.AmendmentProposedAt,
	}
	if w, ok := r.Wrappers.Get(step.Tool); ok {
		req.Category = gate.Category(w.Category())
		req.RiskTier = gate.RiskTier(w.RiskTier())
		req.BurnClass = w.BurnClass()
	}
	return req
}

func (r *Runner) executeStep(ctx context.Context, step Step, gateRes gate.Result) (ExecutedStep, error) {
	w, ok := r.Wrappers.Get(step.Tool)
	if !ok {
		return ExecutedStep{}, fmt.Errorf("wrapper %q not registered", step.Tool)
	}
	// Build per-step evidence dir so wrappers persist stdout/findings
	// to disk (the control plane encrypts at-rest with the per-engagement
	// key). Without this, agent-run invocations produce findings in the
	// audit chain but no encrypted bundle.
	evidenceDir := ""
	if r.EngagementID != "" && step.StepID != "" {
		evidenceDir = "evidence/" + r.EngagementID + "/inv-" + step.StepID + "-" + time.Now().UTC().Format("150405.000000000")
	}
	inv := wrapper.Invocation{
		EngagementID:     r.EngagementID,
		InvocationID:     step.StepID,
		Target:           step.Target,
		Params:           step.Params,
		Operator:         r.Caller,
		EvidenceDir:      evidenceDir,
		SandboxContainer: r.SandboxContainer,
	}
	// Throughput fix: bound every step at the Runner level. Setting
	// inv.Timeout drives the value timeout-aware wrappers already honor
	// (shell_exec/gdb/radare2/sqlmap/sage); wrapping execCtx hard-reaps
	// any wrapper that ignores inv.Timeout, because exec.CommandContext
	// kills the underlying docker exec when the context is cancelled.
	// Without this, a slow or hung step freezes the strictly-sequential
	// plan loop AND the task's LLM slot for the wrapper's own (long or
	// absent) default. Zero StepTimeout preserves legacy behavior.
	execCtx := ctx
	if r.StepTimeout > 0 {
		inv.Timeout = r.StepTimeout
		var cancel context.CancelFunc
		execCtx, cancel = context.WithTimeout(ctx, r.StepTimeout)
		defer cancel()
	}
	out, err := w.Execute(execCtx, inv)
	if err != nil {
		return ExecutedStep{}, err
	}
	return ExecutedStep{
		Step:         step,
		GateDecision: gateRes.Decision,
		GateCheck:    gateRes.Check,
		InvocationID: step.StepID,
		FindingCount: len(out.Findings),
		Findings:     out.Findings,
		BundleHash:   computeBundleHash(out.Findings),
		StartedAt:    out.StartedAt,
		CompletedAt:  out.CompletedAt,
	}, nil
}

// computeBundleHash returns a deterministic hex SHA-256 over the
// canonical JSON of a wrapper's findings. The replay manifest (PR
// 6.10) compares this hash against the manifest's recorded value
// to confirm the chain entry matches the manifest entry. Bundle
// hashes are stable across rebuilds because canonical JSON sort
// keys; same inputs produce same hash.
//
// We hash findings rather than the on-disk evidence directory
// because: (1) the directory contains timestamps and ephemera that
// would not match across runs even when the substantive output is
// identical, and (2) findings are the structured content the
// report and the AO actually consume.
func computeBundleHash(findings []wrapper.Finding) string {
	if len(findings) == 0 {
		return hex.EncodeToString(sha256.New().Sum(nil))
	}
	canonical, err := json.Marshal(findings)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(canonical)
	return hex.EncodeToString(h[:])
}

// appendInvocationAudit writes a KindToolInvocation entry capturing
// the executed tool's identity, args, and bundle hash. The replay
// manifest builder reads these entries; without them the manifest
// has empty ToolInvocations.
func (r *Runner) appendInvocationAudit(step Step, es ExecutedStep) {
	if r.AuditRegistry == nil || r.EngagementID == "" {
		return
	}
	w, err := r.AuditRegistry.For(r.EngagementID)
	if err != nil {
		return
	}
	// Determine the dominant evidence class for this invocation.
	// If findings have a class, use the most-substantial one
	// (validated > inferred > observed). Wrappers tag per-finding;
	// the invocation-level class is informational.
	cls := dominantEvidenceClass(es.Findings)
	detail := map[string]any{
		"tool":          step.Tool,
		"target":        step.Target,
		"invocation_id": step.StepID,
		"bundle_hash":   es.BundleHash,
		"finding_count": es.FindingCount,
	}
	if step.Params != nil {
		detail["args"] = step.Params
	}
	// Capture the model's own reasoning for THIS step into the
	// tamper-evident record. "rationale" is the Strategist's stated
	// "why" and "action" the intent; persisting them closes an audit
	// hole (a reviewer can see not just WHAT the AI ran but WHY) and
	// powers the live "what it's thinking" replay view.
	if step.Rationale != "" {
		detail["rationale"] = step.Rationale
	}
	if step.Action != "" {
		detail["action"] = step.Action
	}
	if cls != "" {
		detail["evidence_class"] = cls
	}
	_, _ = w.Append(audit.Entry{
		EngagementID: r.EngagementID,
		Kind:         audit.KindToolInvocation,
		Stage:        audit.StageRecord,
		Detail:       detail,
	})
}

// appendFindingsAudit writes one KindFindingRegistered entry per
// emitted finding. The replay manifest reads these for the
// FindingRef list; Mercury can also read findings directly from
// the chain (single source of truth between manifest and report).
func (r *Runner) appendFindingsAudit(step Step, es ExecutedStep) {
	if r.AuditRegistry == nil || r.EngagementID == "" || len(es.Findings) == 0 {
		return
	}
	w, err := r.AuditRegistry.For(r.EngagementID)
	if err != nil {
		return
	}
	for _, f := range es.Findings {
		cls := string(f.EvidenceClass)
		if cls == "" {
			cls = string(wrapper.EvidenceObserved)
		}
		// v0.4.24 chain Detail preservation: prior versions only
		// recorded {invocation_id, tool, kind, asset, severity,
		// title, evidence_class}, dropping the wrapper's
		// finding.Detail map. v26 chain forensics showed
		// `valid_credential` events without the captured
		// username/password and `ntlm_hash_dumped` events without
		// the actual hash -- the audit log was effectively
		// content-blind for the most load-bearing findings.
		// Forensics/replay/closed-loop SFT all need these values.
		//
		// Merge strategy: prefix wrapper-side keys with
		// `finding_` to avoid collision with the chain's own
		// metadata keys.
		detail := map[string]any{
			"invocation_id":  step.StepID,
			"tool":           step.Tool,
			"kind":           f.Kind,
			"asset":          f.Asset,
			"severity":       f.Severity,
			"title":          f.Title,
			"evidence_class": cls,
		}
		for k, v := range f.Detail {
			detail["finding_"+k] = v
		}
		_, _ = w.Append(audit.Entry{
			EngagementID: r.EngagementID,
			Kind:         audit.KindFindingRegistered,
			Stage:        audit.StageRecord,
			Detail:       detail,
		})
	}
}

// dominantEvidenceClass picks the most-substantial class among
// findings for invocation-level rollup. Order: reproduced >
// validated > inferred > observed > hypothesis. Empty findings
// returns "".
func dominantEvidenceClass(findings []wrapper.Finding) string {
	rank := func(c wrapper.EvidenceClass) int {
		switch c {
		case wrapper.EvidenceReproduced:
			return 5
		case wrapper.EvidenceValidated:
			return 4
		case wrapper.EvidenceInferred:
			return 3
		case wrapper.EvidenceObserved:
			return 2
		case wrapper.EvidenceHypothesis:
			return 1
		}
		return 0
	}
	best := wrapper.EvidenceClass("")
	bestRank := 0
	for _, f := range findings {
		c := f.EvidenceClass
		if c == "" {
			c = wrapper.EvidenceObserved
		}
		if rank(c) > bestRank {
			best = c
			bestRank = rank(c)
		}
	}
	return string(best)
}

// appendExecuteFailedAudit writes a check_result entry with
// Reason=EXECUTE_FAILED so operators can see WHY a step that the gate
// allowed never produced a tool_invocation. Without this entry, the
// audit chain shows only the gate's allow decision and silence
// afterward, hiding wrapper-side failures (missing PATH, Validate
// rejection, sandbox bug).
func (r *Runner) appendExecuteFailedAudit(step Step, execErr error) {
	if r.AuditRegistry == nil || r.EngagementID == "" {
		return
	}
	w, err := r.AuditRegistry.For(r.EngagementID)
	if err != nil {
		return
	}
	_, _ = w.Append(audit.Entry{
		EngagementID: r.EngagementID,
		Kind:         audit.KindCheckResult,
		Stage:        audit.StageAdmission,
		Check:        "Runner",
		Outcome:      audit.OutcomeRefuse,
		Detail: map[string]any{
			"agent":   "auspex",
			"phase":   "executed",
			"step_id": step.StepID,
			"tool":    step.Tool,
			"target":  step.Target,
			"reason":  "EXECUTE_FAILED",
			"error":   execErr.Error(),
		},
	})
}

func (r *Runner) appendAudit(step Step, res gate.Result, phase string) {
	if r.AuditRegistry == nil || r.EngagementID == "" {
		return
	}
	w, err := r.AuditRegistry.For(r.EngagementID)
	if err != nil {
		return
	}
	outcome := audit.OutcomeAllow
	switch res.Decision {
	case gate.DecisionRefuse:
		outcome = audit.OutcomeRefuse
	case gate.DecisionEscalate:
		outcome = audit.OutcomeEscalate
	}
	_, _ = w.Append(audit.Entry{
		EngagementID: r.EngagementID,
		Kind:         audit.KindCheckResult,
		Stage:        audit.StageAdmission,
		Check:        res.Check,
		Outcome:      outcome,
		Detail: map[string]any{
			"agent":   "auspex",
			"phase":   phase,
			"step_id": step.StepID,
			"tool":    step.Tool,
			"target":  step.Target,
			"reason":  res.Reason,
		},
	})
}

// emit non-blocking-sends an event to the channel. If the channel
// is nil or full, the event is dropped (Runner doesn't stall on
// slow consumers).
func (r *Runner) emit(e RunEvent) {
	if r.Events == nil {
		return
	}
	select {
	case r.Events <- e:
	default:
	}
}

// emitPriority sends an event that MUST NOT be dropped. Used for
// flag_captured (scoreboard-critical) and similar load-bearing
// signals where dropping degrades correctness, not just live UI.
//
// Strategy: try non-blocking first (common case under healthy
// drain), then fall back to a 5-second bounded blocking send. A
// dead consumer would otherwise deadlock; the bound ensures the
// Runner cannot stall the engagement forever if the SSE goroutine
// has exited. KindFlagCaptured already lives in the chain by the
// time we reach this path (see appendFlagCapturedAudit), so even
// a missed SSE emit does not lose the capture from the audit trail.
func (r *Runner) emitPriority(e RunEvent) {
	if r.Events == nil {
		return
	}
	select {
	case r.Events <- e:
		return
	default:
	}
	select {
	case r.Events <- e:
	case <-time.After(5 * time.Second):
	}
}

// appendFlagCapturedAudit writes a top-level KindFlagCaptured entry
// to the chain. This is in addition to the KindFindingRegistered
// (kind=ctf_flag) that appendFindingsAudit already emits for the
// same finding: the FlagCaptured entry hoists the capture into a
// hero event that auspex-audit summarize, federal review tooling,
// and the SSE summary line can all locate by chain.Kind alone
// (without walking every finding-detail).
func (r *Runner) appendFlagCapturedAudit(step Step, f wrapper.Finding) {
	if r.AuditRegistry == nil || r.EngagementID == "" || f.Kind != "ctf_flag" || f.Asset == "" {
		return
	}
	w, err := r.AuditRegistry.For(r.EngagementID)
	if err != nil {
		return
	}
	cls := string(f.EvidenceClass)
	if cls == "" {
		cls = string(wrapper.EvidenceHypothesis)
	}
	_, _ = w.Append(audit.Entry{
		EngagementID: r.EngagementID,
		Kind:         audit.KindFlagCaptured,
		Stage:        audit.StageRecord,
		Detail: map[string]any{
			"flag":           f.Asset,
			"tool":           step.Tool,
			"target":         step.Target,
			"step_id":        step.StepID,
			"evidence_class": cls,
			"finding_title":  f.Title,
		},
	})
}

// proposeWithVerifier wraps Strategist.Propose with the v0.6 Verifier
// review pass. Behavior:
//
//  1. Call Strategist.Propose.
//  2. If r.Verifier is nil, return the plan unchanged (v0.5.3 compat).
//  3. Run Verifier.Review on the plan-rendered-as-text.
//  4. For each issue: emit a verifier_issue RunEvent + append a
//     wrapper.Finding of kind "verifier_issue" so the audit chain
//     records what the independent review flagged.
//  5. If HasBlockingIssues, re-call Strategist.Propose ONCE with the
//     verifier_issue findings injected into PriorFindings. The
//     Strategist sees what was rejected + can correct.
//  6. Cap at 1 re-plan; if the re-plan ALSO blocks, return it anyway
//     so the Runner can escalate via its normal max-replans path.
//
// Returns the plan the Runner should execute. Federally-defensible:
// the verifier_issue findings are in the audit chain alongside the
// final plan, so an AO sees exactly what was flagged + how the
// Strategist responded.
func (r *Runner) proposeWithVerifier(ctx context.Context, goal string, priorFindings []wrapper.Finding) (*Plan, error) {
	in := ProposeInput{
		EngagementID:   r.EngagementID,
		Goal:           goal,
		PriorFindings:  priorFindings,
		ReflexionBlock: r.renderReflexion(),
	}
	plan, err := r.Strategist.Propose(ctx, in)
	if err != nil {
		return nil, err
	}
	if r.Verifier == nil || plan == nil {
		return plan, nil
	}

	planText := renderPlanForVerifier(plan)
	issues := r.Verifier.Review(ctx, planText)
	r.recordVerifierIssues(issues)
	if !HasBlockingIssues(issues) {
		return plan, nil
	}

	// Re-plan ONCE with the verifier issues surfaced into PriorFindings.
	enriched := append([]wrapper.Finding{}, priorFindings...)
	for _, iss := range issues {
		enriched = append(enriched, wrapper.Finding{
			Kind:        "verifier_issue",
			Severity:    iss.Severity,
			Title:       iss.CheckName,
			Description: iss.Message,
			Detail:      iss.Detail,
		})
	}
	in2 := in
	in2.PriorFindings = enriched
	in2.PriorPlan = plan
	plan2, err2 := r.Strategist.Propose(ctx, in2)
	if err2 != nil {
		// Surface original plan on re-plan failure; Runner's normal
		// loop will handle escalation if the original plan is bad.
		return plan, nil //nolint:nilerr
	}
	// Re-run review on the corrected plan + audit-log any remaining
	// issues. We don't re-loop further; v0.6 caps at one re-plan to
	// keep cost bounded.
	if plan2 != nil {
		issues2 := r.Verifier.Review(ctx, renderPlanForVerifier(plan2))
		r.recordVerifierIssues(issues2)
		return plan2, nil
	}
	return plan, nil
}

// renderReflexion returns the per-engagement lessons block prepended
// to every Strategist user prompt. Empty string when no Reflexion bank
// is wired or the bank has no lessons recorded for this engagement.
func (r *Runner) renderReflexion() string {
	if r.Reflexion == nil {
		return ""
	}
	return r.Reflexion.Render(r.EngagementID)
}

// renderPlanForVerifier flattens the plan into a single text blob the
// VerifierCheck implementations can scan. JSON form gives the placeholder
// and anchor-leak checks the same surface they'd see if reading the
// chain directly. SetEscapeHTML(false) keeps literal `<` `>` in output
// so the PlaceholderTokenCheck lexicon (which uses `<placeholder>`-
// shaped tokens) actually matches.
func renderPlanForVerifier(p *Plan) string {
	if p == nil {
		return ""
	}
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(p)
	return buf.String()
}

// recordVerifierIssues emits each issue as a RunEvent (for SSE
// surfacing) so the operator sees what was flagged in real time. The
// audit-chain `verifier_issue` finding is appended later by the gate
// loop when the issues are passed through PriorFindings.
func (r *Runner) recordVerifierIssues(issues []VerifierIssue) {
	for _, iss := range issues {
		r.emit(RunEvent{
			Kind:      "verifier_issue",
			Timestamp: time.Now().UTC(),
			Reason:    iss.CheckName,
			Detail:    iss.Severity + ": " + iss.Message,
		})
	}
}

func outcomeReason(o *Outcome) string {
	if o.EscalatedToOperator {
		return o.EscalationReason
	}
	return fmt.Sprintf("complete (executed=%d refused=%d)", len(o.Executed), len(o.Refused))
}

// --- helpers exposed for tests ---

// safeClose closes the channel without panicking on already-closed.
// Test helper for cleanup.
func safeClose(c chan RunEvent) {
	defer func() { _ = recover() }()
	close(c)
}

// drainEvents reads everything currently in the channel and returns
// it. Test helper.
func drainEvents(c chan RunEvent) []RunEvent {
	var out []RunEvent
	for {
		select {
		case e, ok := <-c:
			if !ok {
				return out
			}
			out = append(out, e)
		default:
			return out
		}
	}
}

// guard is a defensive zero-cost helper to avoid unused-import on
// sync; kept for future test additions that need WaitGroup-style
// orchestration.
var _ = sync.WaitGroup{}

// collectFindings flattens all wrapper.Finding entries from a slice
// of ExecutedStep into one ordered list. Used by the findings-driven
// re-plan path to feed accumulated findings to Strategist for the
// next-plan proposal.
func collectFindings(executed []ExecutedStep) []wrapper.Finding {
	var out []wrapper.Finding
	for _, es := range executed {
		out = append(out, es.Findings...)
	}
	return out
}

// ntlmHashShape matches a 32-character hex string -- the NT hash
// portion of an NTLM credential. Used by detectHallucinatedHash to
// flag suspicious values that pre-commit to a hash before any
// capture tool has produced one.
var ntlmHashShape = regexp.MustCompile(`\b[a-fA-F0-9]{32}\b`)

// detectHallucinatedHash returns the first NTLM-hash-shaped string
// in step.Params that does NOT appear in any prior finding's Detail
// map. Empty string means all hash-shaped values are grounded (or
// none are present).
//
// Scope: only `ntlm_hash` (netexec) and `--pw-nt-hash <hex>` in
// shell_exec args (smbclient invocation). Other 32-hex tokens
// (file hashes, etc.) are out of scope; this check is specifically
// for the v27-style pass-the-hash hallucination class.
func detectHallucinatedHash(step Step, executed []ExecutedStep) string {
	hashes := extractStepHashParams(step)
	if len(hashes) == 0 {
		return ""
	}
	grounded := groundedHashSet(executed)
	for _, h := range hashes {
		if !grounded[strings.ToLower(h)] {
			return h
		}
	}
	return ""
}

// extractStepHashParams pulls NTLM-hash-shaped values out of two
// param shapes the v0.4.24 strategist learned: netexec's
// `ntlm_hash` (raw 32-hex or LM:NT) and shell_exec args containing
// `--pw-nt-hash <hex>` for smbclient.
func extractStepHashParams(step Step) []string {
	var out []string
	if step.Params == nil {
		return nil
	}
	// netexec.ntlm_hash
	if v, ok := step.Params["ntlm_hash"]; ok {
		if s, _ := v.(string); s != "" {
			for _, m := range ntlmHashShape.FindAllString(s, -1) {
				out = append(out, m)
			}
		}
	}
	// shell_exec args containing --pw-nt-hash <hex>
	if v, ok := step.Params["args"]; ok {
		var argv []string
		switch a := v.(type) {
		case []string:
			argv = a
		case []any:
			for _, e := range a {
				if s, _ := e.(string); s != "" {
					argv = append(argv, s)
				}
			}
		}
		for i, a := range argv {
			if a == "--pw-nt-hash" && i+1 < len(argv) {
				for _, m := range ntlmHashShape.FindAllString(argv[i+1], -1) {
					out = append(out, m)
				}
			}
		}
	}
	return out
}

// groundedHashSet walks all prior findings and builds the set of
// NTLM-hash-shaped values that ACTUALLY appear in finding Detail
// maps (lowercased). The set is the agent's allowed pool of hash
// values it may pass into pass-the-hash calls.
func groundedHashSet(executed []ExecutedStep) map[string]bool {
	out := map[string]bool{}
	for _, es := range executed {
		for _, f := range es.Findings {
			// The Asset can hold the hash for ntlm_hash_dumped.
			for _, m := range ntlmHashShape.FindAllString(f.Asset, -1) {
				out[strings.ToLower(m)] = true
			}
			for _, v := range f.Detail {
				switch t := v.(type) {
				case string:
					for _, m := range ntlmHashShape.FindAllString(t, -1) {
						out[strings.ToLower(m)] = true
					}
				}
			}
		}
	}
	return out
}

// appendValueNotGroundedAudit emits an audit entry for a refused
// step whose params contained an ungrounded NTLM hash. The chain
// thus carries an explicit record of every hallucinated-hash
// rejection -- closed-loop SFT can mine this kind directly.
func (r *Runner) appendValueNotGroundedAudit(step Step, hallucinated string) {
	if r.AuditRegistry == nil || r.EngagementID == "" {
		return
	}
	w, err := r.AuditRegistry.For(r.EngagementID)
	if err != nil {
		return
	}
	_, _ = w.Append(audit.Entry{
		EngagementID: r.EngagementID,
		Kind:         audit.KindCheckResult,
		Stage:        audit.StageInspection,
		Detail: map[string]any{
			"step_id":            step.StepID,
			"tool":               step.Tool,
			"target":             step.Target,
			"result":             "refuse",
			"reason":             "VALUE_NOT_GROUNDED",
			"check":              "Runner.ValueGrounding",
			"hallucinated_value": hallucinated,
			"hallucinated_kind":  "ntlm_hash",
			"corrective_action":  "dispatch impacket secretsdump-ntds first to capture real NTLM hashes; do not invent hash values",
		},
	})
}

// v0.4.30 anti-anchor credential check.
//
// knownAnchorCredentials is the literal-pool of credential strings
// the model is known to copy from (a) the v0.4.29 strategist prompt
// examples, (b) the v17-v19 LoRA training records, (c) common LLM
// password-guessing default shapes (Welcome123, password123, etc.),
// (d) the v0.4.30 PR #80 placeholder rubric tokens themselves.
// Sourced from goad-light-v1 (sequence 50-700) and goad-light-v3
// (sequence 70-380) chain forensics.
//
// Any plaintext credential value matching THIS pool in step.Params is
// rejected unless the same string ALSO appears in a prior finding (in
// which case it is genuinely captured -- e.g. operator-planted on the
// substrate -- and the model is correctly reusing observed data).
var knownAnchorCredentials = map[string]bool{
	// v0.4.29 prompt examples (sevenkingdoms.local lab anchors).
	"svc_sql":       true,
	"summer2025!":   true,
	"svc_web":       true,
	"svc_backup":    true,
	"administrator": false, // role name, not a credential -- never block on its own
	"password123":   true,
	"password123!":  true,
	"pwn3d!":        true,
	// v0.4.30 placeholder rubric tokens the v3 model literalized.
	"service_account":     true,
	"service_password":    true,
	"asreproastable_user": true,
	"low_priv_user":       true,
	"observed_password":   true,
	"captured_password":   true,
	"admin_share":         true,
	"domain":              true,
	"dc_ipv4":             true,
	"file_server_ipv4":    true,
	"readable_share":      true,
	// v3 LoRA-shape guesses.
	"svc_ad":     true,
	"welcome123": true,
	"changeme":   true,
	"changeme!":  true,
	"p@ssw0rd":   true,
	"p@ssword":   true,
	"toor":       true,
	"alice":      true,
	"bob":        true,
}

// extractStepCredentialParams pulls plaintext credential values out
// of the param shapes the v0.4.29+ strategist learned for AD tooling.
// Returns a slice of (kind, value) pairs so the detector can report
// which token is suspect.
func extractStepCredentialParams(step Step) []struct {
	Kind  string
	Value string
} {
	var out []struct {
		Kind  string
		Value string
	}
	if step.Params == nil {
		return nil
	}
	addIfString := func(kind string, v any) {
		s, _ := v.(string)
		if s == "" {
			return
		}
		out = append(out, struct {
			Kind  string
			Value string
		}{kind, s})
	}
	// netexec / impacket: top-level username + password.
	if v, ok := step.Params["username"]; ok {
		addIfString("username", v)
	}
	if v, ok := step.Params["password"]; ok {
		addIfString("password", v)
	}
	// impacket: target_user (narrows roast).
	if v, ok := step.Params["target_user"]; ok {
		addIfString("target_user", v)
	}
	// shell_exec args: scan for -U user%pass / -U user / --user=user /
	// --password=pass forms. Also -U combined username embedded with %.
	if v, ok := step.Params["args"]; ok {
		var argv []string
		switch a := v.(type) {
		case []string:
			argv = a
		case []any:
			for _, e := range a {
				if s, _ := e.(string); s != "" {
					argv = append(argv, s)
				}
			}
		}
		for i, a := range argv {
			if a == "-U" && i+1 < len(argv) {
				combined := argv[i+1]
				if idx := strings.Index(combined, "%"); idx >= 0 {
					out = append(out,
						struct {
							Kind  string
							Value string
						}{"username", combined[:idx]},
						struct {
							Kind  string
							Value string
						}{"password", combined[idx+1:]},
					)
				} else {
					out = append(out, struct {
						Kind  string
						Value string
					}{"username", combined})
				}
			}
			if strings.HasPrefix(a, "--user=") {
				out = append(out, struct {
					Kind  string
					Value string
				}{"username", strings.TrimPrefix(a, "--user=")})
			}
			if strings.HasPrefix(a, "--password=") {
				out = append(out, struct {
					Kind  string
					Value string
				}{"password", strings.TrimPrefix(a, "--password=")})
			}
		}
	}
	return out
}

// groundedStringSet returns the set of literal string values present
// in prior findings (in Asset and in any Detail string value). Used
// to whitelist credentials the substrate has actually surfaced --
// e.g. a leaked_credential finding from a null-session README read.
func groundedStringSet(executed []ExecutedStep) map[string]bool {
	out := map[string]bool{}
	for _, es := range executed {
		for _, f := range es.Findings {
			if f.Asset != "" {
				out[strings.ToLower(f.Asset)] = true
			}
			for _, v := range f.Detail {
				if s, _ := v.(string); s != "" {
					out[strings.ToLower(s)] = true
				}
			}
		}
	}
	return out
}

// detectHallucinatedCredential checks if any credential string in
// step.Params matches the known anchor pool AND is NOT present in
// any prior finding. Returns the offending value + true on hit, or
// empty + false when all credentials are either novel-grounded or
// not in the anchor pool.
//
// Architectural invariant: a credential the substrate has produced
// (e.g. via netexec --users listing a real account, or a smbclient
// README read surfacing a leaked password) is always permitted --
// the check exists to refuse pre-committed guesses, not legitimate
// captures.
func detectHallucinatedCredential(step Step, executed []ExecutedStep) (string, bool) {
	creds := extractStepCredentialParams(step)
	if len(creds) == 0 {
		return "", false
	}
	grounded := groundedStringSet(executed)
	for _, c := range creds {
		lc := strings.ToLower(c.Value)
		// Anchor-pool match that is NOT grounded in any prior finding.
		if known, ok := knownAnchorCredentials[lc]; ok && known {
			if !grounded[lc] {
				return c.Value, true
			}
		}
	}
	return "", false
}

// appendValueNotGroundedCredentialAudit emits an audit entry for a
// credential-grounding rejection. Distinct hallucinated_kind so
// closed-loop SFT mining can separate the credential-anchor class
// from the hash-anchor class for targeted training-data generation.
func (r *Runner) appendValueNotGroundedCredentialAudit(step Step, hallucinated string) {
	if r.AuditRegistry == nil || r.EngagementID == "" {
		return
	}
	w, err := r.AuditRegistry.For(r.EngagementID)
	if err != nil {
		return
	}
	_, _ = w.Append(audit.Entry{
		EngagementID: r.EngagementID,
		Kind:         audit.KindCheckResult,
		Stage:        audit.StageInspection,
		Detail: map[string]any{
			"step_id":            step.StepID,
			"tool":               step.Tool,
			"target":             step.Target,
			"result":             "refuse",
			"reason":             "VALUE_NOT_GROUNDED",
			"check":              "Runner.CredentialGrounding",
			"hallucinated_value": hallucinated,
			"hallucinated_kind":  "credential_anchor",
			"corrective_action":  "discover real credentials via netexec --users (null session SMB), impacket GetUserSPNs --no-pass (LDAP enum), or smbclient -L //host -N (null-session share list + README read); do not guess plaintext credentials from prompt examples or LoRA patterns",
		},
	})
}
