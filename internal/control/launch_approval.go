package control

import (
	"fmt"

	"gopkg.in/yaml.v3"

	"github.com/thornveil-ai/auspex/internal/commitment"
)

// launch_approval.go is the security core of the dual-control launch
// console: it binds an approver's commitment receipt to a specific
// (engagement, goal, policy) and verifies the ed25519 signature against
// the registered approver key set. A receipt that authorizes a different
// goal or policy, is signed by an unknown party, or fails signature
// verification is rejected — the launch cannot proceed on a forged or
// mis-scoped approval.

// launchRequestSummary is the canonical request a launch-approval receipt
// binds to. Reusing commitment.RequestSummary (rather than a new receipt
// type) means the existing Issue/Verify + HashRequest machinery enforces
// the binding: Action pins it as a launch, Target pins the exact goal,
// Tool pins the exact signed-policy hash. Change any of those and the
// receipt's RequestHash no longer matches.
func launchRequestSummary(engagementID, goal, policyHash string) commitment.RequestSummary {
	return commitment.RequestSummary{
		EngagementID: engagementID,
		Action:       "launch_engagement",
		Category:     "launch",
		Target:       goal,
		Tool:         policyHash,
	}
}

// verifyLaunchApproval parses a pasted commitment-receipt YAML, confirms
// its signer is a registered approver, and verifies the signature binds to
// exactly this (engagement, goal, policy). On success it returns the
// approver identity (receipt.SignedBy) for the dual-control distinct-signer
// count. Any failure returns a non-nil error and an empty id.
func (s *Server) verifyLaunchApproval(receiptYAML, engagementID, goal, policyHash string) (string, error) {
	r, err := commitment.ParseReceipt([]byte(receiptYAML))
	if err != nil {
		return "", fmt.Errorf("parse receipt: %w", err)
	}
	if r.SignedBy == "" {
		return "", fmt.Errorf("receipt has no signer")
	}
	pub, ok := s.approverKeys[r.SignedBy]
	if !ok {
		return "", fmt.Errorf("signer %q is not a registered approver", r.SignedBy)
	}
	summary := launchRequestSummary(engagementID, goal, policyHash)
	if err := commitment.Verify(r, pub, commitment.VerifyOptions{Request: summary}); err != nil {
		return "", fmt.Errorf("approval does not verify for this launch: %w", err)
	}
	return r.SignedBy, nil
}

// launchApprovalRequestYAML renders the RequestSummary an approver must
// sign for this launch, as copy-pasteable YAML. The operator hands this to
// each approver, who signs it out-of-band with their key via
// `auspex-commit issue --request <this> --key <approver.pem> --signed-by <id>`
// and returns the receipt to paste into the approval form. Surfacing it in
// the UI makes the dual-control loop self-documenting.
func launchApprovalRequestYAML(engagementID, goal, policyHash string) string {
	b, err := yaml.Marshal(launchRequestSummary(engagementID, goal, policyHash))
	if err != nil {
		return ""
	}
	return string(b)
}
