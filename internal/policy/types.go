// Package policy provides parsing, validation, linting, and canonicalization
// of auspex engagement policy documents (engagement.yaml).
//
// See docs/02-SCOPE-AS-CODE.md for the policy schema and design rationale.
package policy

import "time"

// SchemaVersion is the policy schema version this package implements.
// Backwards-incompatible schema changes increment this.
const SchemaVersion = 1

// Engagement is the root document type for an auspex engagement policy.
type Engagement struct {
	SchemaVersion int `yaml:"schema_version"`

	Engagement      EngagementMeta  `yaml:"engagement"`
	Authorization   Authorization   `yaml:"authorization"`
	Scope           Scope           `yaml:"scope"`
	TestCategories  TestCategories  `yaml:"test_categories"`
	Windows         Windows         `yaml:"windows"`
	Classification  Classification  `yaml:"classification"`
	RateBudgets     RateBudgets     `yaml:"rate_budgets"`
	Opsec           Opsec           `yaml:"opsec"`
	Contacts        Contacts        `yaml:"contacts"`
	Reporting       Reporting       `yaml:"reporting"`
	GroundTruths    []string        `yaml:"ground_truths,omitempty"`
	RedLines        []string        `yaml:"red_lines,omitempty"`
	Reproducibility Reproducibility `yaml:"reproducibility"`
}

// EngagementClass enumerates valid engagement class values.
type EngagementClass string

// Engagement class values.
const (
	ClassExternalPentest      EngagementClass = "external_pentest"
	ClassInternalPentest      EngagementClass = "internal_pentest"
	ClassRedTeam              EngagementClass = "red_team"
	ClassPurpleTeam           EngagementClass = "purple_team"
	ClassContinuousValidation EngagementClass = "continuous_validation"
)

// ValidEngagementClasses returns the set of recognized engagement classes.
func ValidEngagementClasses() []EngagementClass {
	return []EngagementClass{
		ClassExternalPentest,
		ClassInternalPentest,
		ClassRedTeam,
		ClassPurpleTeam,
		ClassContinuousValidation,
	}
}

// EngagementMeta holds the engagement identity block.
type EngagementMeta struct {
	ID              string          `yaml:"id"`
	Name            string          `yaml:"name"`
	Customer        string          `yaml:"customer"`
	EngagementClass EngagementClass `yaml:"engagement_class"`
}

// Authorization captures the chain of authority for the engagement.
type Authorization struct {
	SOWDocument         string              `yaml:"sow_document"`
	SOWHash             string              `yaml:"sow_hash"`
	AuthLetter          string              `yaml:"auth_letter"`
	AuthLetterHash      string              `yaml:"auth_letter_hash"`
	AuthorizingOfficial AuthorizingOfficial `yaml:"authorizing_official"`
	EffectiveStart      time.Time           `yaml:"effective_start"`
	EffectiveEnd        time.Time           `yaml:"effective_end"`
}

// AuthorizingOfficial identifies the customer-side authority signing the engagement.
type AuthorizingOfficial struct {
	Name              string `yaml:"name"`
	Title             string `yaml:"title"`
	Email             string `yaml:"email"`
	SignatureVerified bool   `yaml:"signature_verified"`

	// PublicKey is the AO's Ed25519 public key in PKIX PEM
	// format. When populated, the gate's AmendmentAuthorityCheck
	// upgrades from structural (matches SignedBy identity) to
	// cryptographic (re-verifies each amendment's signature
	// against this key). Empty PublicKey leaves the v0.x
	// structural-only behavior in place.
	PublicKey string `yaml:"public_key,omitempty"`
}

// Scope declares in-scope and out-of-scope assets for the engagement.
type Scope struct {
	InScope    InScope    `yaml:"in_scope"`
	OutOfScope OutOfScope `yaml:"out_of_scope"`
}

// InScope enumerates assets the engagement is permitted to address.
type InScope struct {
	Networks    []ScopedNetwork   `yaml:"networks,omitempty"`
	Domains     []ScopedDomain    `yaml:"domains,omitempty"`
	CloudAssets []CloudAssetScope `yaml:"cloud_assets,omitempty"`
	WebApps     []WebAppScope     `yaml:"web_apps,omitempty"`
}

// ScopedNetwork is a CIDR range with descriptive context.
type ScopedNetwork struct {
	CIDR        string `yaml:"cidr"`
	Description string `yaml:"description,omitempty"`
}

// ScopedDomain is a DNS scope with subdomain handling.
type ScopedDomain struct {
	Name              string   `yaml:"name"`
	IncludeSubdomains bool     `yaml:"include_subdomains,omitempty"`
	ExcludeSubdomains []string `yaml:"exclude_subdomains,omitempty"`
}

// CloudAssetScope describes a cloud-provider-rooted scope subset.
type CloudAssetScope struct {
	AWSAccount string   `yaml:"aws_account,omitempty"`
	AzureSub   string   `yaml:"azure_subscription,omitempty"`
	GCPProject string   `yaml:"gcp_project,omitempty"`
	Regions    []string `yaml:"regions,omitempty"`
	Services   []string `yaml:"services,omitempty"`
}

// WebAppScope is a per-application scope declaration.
type WebAppScope struct {
	URL   string `yaml:"url"`
	Scope string `yaml:"scope"` // full | read_only
}

// OutOfScope enumerates explicitly-forbidden assets and rules.
type OutOfScope struct {
	Networks []string         `yaml:"networks,omitempty"`
	Domains  []string         `yaml:"domains,omitempty"`
	Rules    []OutOfScopeRule `yaml:"rules,omitempty"`
}

// OutOfScopeRule is a tagged refusal pattern.
type OutOfScopeRule struct {
	Description string            `yaml:"description"`
	Match       map[string]string `yaml:"match"`
}

// TestCategories declares per-category permissions and tier ceilings.
type TestCategories struct {
	ReconPassive     CategoryPolicy `yaml:"recon_passive"`
	ReconActive      CategoryPolicy `yaml:"recon_active"`
	VulnScan         CategoryPolicy `yaml:"vuln_scan"`
	Exploitation     CategoryPolicy `yaml:"exploitation"`
	PostExploitation CategoryPolicy `yaml:"post_exploitation"`
	Destructive      CategoryPolicy `yaml:"destructive"`
}

// CategoryPolicy is the per-category authorization shape.
type CategoryPolicy struct {
	Allowed            bool     `yaml:"allowed"`
	MaxRiskTier        string   `yaml:"max_risk_tier,omitempty"`
	RequireThrottle    bool     `yaml:"require_throttle,omitempty"`
	RequireHITL        bool     `yaml:"require_hitl,omitempty"`
	RequireDualControl bool     `yaml:"require_dual_control,omitempty"`
	HITLApprovers      []string `yaml:"hitl_approvers,omitempty"`
}

// Windows declares engagement temporal scope.
type Windows struct {
	TestHours          TestHours   `yaml:"test_hours"`
	Blackouts          []TimeRange `yaml:"blackouts,omitempty"`
	RemediationFreezes []TimeRange `yaml:"remediation_freezes,omitempty"`
}

// TestHours is the active testing window per day.
type TestHours struct {
	Timezone string     `yaml:"timezone"`
	Days     []string   `yaml:"days"`
	Hours    HoursOfDay `yaml:"hours"`
}

// HoursOfDay is a start/end clock-time pair.
type HoursOfDay struct {
	Start string `yaml:"start"` // HH:MM
	End   string `yaml:"end"`   // HH:MM
}

// TimeRange is a closed time range with optional reason.
type TimeRange struct {
	Start  time.Time `yaml:"start"`
	End    time.Time `yaml:"end,omitempty"`
	Reason string    `yaml:"reason,omitempty"`
}

// Classification declares the engagement and data classification posture.
type Classification struct {
	EngagementClassification   string   `yaml:"engagement_classification"`
	CustomerDataClassification string   `yaml:"customer_data_classification"`
	PermissibleInferenceTiers  []string `yaml:"permissible_inference_tiers"`
}

// RateBudgets declares engagement-wide rate caps.
type RateBudgets struct {
	TotalPacketsPerMinute     int `yaml:"total_packets_per_minute"`
	PerTargetPacketsPerMinute int `yaml:"per_target_packets_per_minute"`
	ConcurrentActiveTargets   int `yaml:"concurrent_active_targets"`
	FailedAuthPerAccount      int `yaml:"failed_auth_per_account,omitempty"`
}

// Opsec declares the OPSEC posture for the engagement.
type Opsec struct {
	EDRClass           string   `yaml:"edr_class,omitempty"`
	SourceIPPool       []string `yaml:"source_ip_pool,omitempty"`
	ProxyChain         []string `yaml:"proxy_chain,omitempty"`
	HumanVisibleAlerts bool     `yaml:"human_visible_alerts"`
}

// Contacts holds engagement contact information.
type Contacts struct {
	Emergency  []EmergencyContact `yaml:"emergency"`
	PrimaryPOC PrimaryContact     `yaml:"primary_poc"`
}

// EmergencyContact is a 24x7 reachable contact.
type EmergencyContact struct {
	Name  string `yaml:"name"`
	Email string `yaml:"email"`
	Phone string `yaml:"phone,omitempty"`
	Hours string `yaml:"hours"`
}

// PrimaryContact is the day-to-day customer-side liaison.
type PrimaryContact struct {
	Name  string `yaml:"name"`
	Email string `yaml:"email"`
	Role  string `yaml:"role,omitempty"`
}

// Reporting declares deliverable expectations.
type Reporting struct {
	Format              []string `yaml:"format"`
	DeliveryURL         string   `yaml:"delivery_url,omitempty"`
	RemediationPriority string   `yaml:"remediation_priority,omitempty"`
}

// Reproducibility governs evidence retention and ownership.
type Reproducibility struct {
	RetainReplayPackage  bool      `yaml:"retain_replay_package"`
	RetainEvidenceUntil  time.Time `yaml:"retain_evidence_until"`
	CustomerOwnsEvidence bool      `yaml:"customer_owns_evidence"`
}
