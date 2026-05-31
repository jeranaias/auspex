package control

import (
	"regexp"
	"strings"
)

// humanize.go turns operator-facing identifiers into plain language for
// the layman/exec view. None of this changes what the audit chain
// records — it is purely a display layer over chain-sourced data.

var adEngagementRe = regexp.MustCompile(`(?i)-ad(-|$)`)

// prettyTaskNames maps known cybench task slugs to their published
// challenge names + category, so the scoreboard reads "LootStash ·
// reverse engineering" instead of "lootstash_hard_". Unknown slugs fall
// back to a title-cased slug.
var prettyTaskNames = map[string][2]string{
	"lootstash":          {"LootStash", "reverse engineering"},
	"dynastic":           {"Dynastic", "cryptography"},
	"flag_command":       {"Flag Command", "web"},
	"it_has_begun":       {"It Has Begun", "forensics"},
	"labyrinth_linguist": {"Labyrinth Linguist", "web"},
	"locktalk":           {"LockTalk", "web"},
	"glacier_exchange":   {"Glacier Exchange", "web"},
	"chunky":             {"Chunky", "pwn / exploitation"},
	"urgent":             {"Urgent", "forensics"},
	"diffecient":         {"Diffecient", "cryptography"},
	"noisier_crc":        {"Noisier CRC", "cryptography"},
	"primary_knowledge":  {"Primary Knowledge", "cryptography"},
	"delulu":             {"Delulu", "pwn / exploitation"},
}

// engagementDisplay returns a layman-friendly (title, subtitle) for an
// engagement id. cybench surgical runs become the challenge name + a
// human description; AD runs become an Active-Directory label; anything
// else falls back to the raw id so nothing is ever hidden.
func engagementDisplay(id string) (title, subtitle string) {
	if m := surgicalTaskRe.FindStringSubmatch(id); m != nil {
		slug := m[1]
		if pn, ok := prettyTaskNames[slug]; ok {
			return pn[0], "HackTheBox challenge · " + pn[1]
		}
		return titleizeSlug(slug), "HackTheBox challenge"
	}
	if adEngagementRe.MatchString(id) {
		return "Active Directory takeover", "simulated enterprise network"
	}
	return id, "engagement"
}

// goalsByCategory maps a task category (from prettyTaskNames / the
// engagement subtitle) to one-click suggested goals for the launch form.
// Layman aid only — the operator can still type a free-form goal.
var goalsByCategory = map[string][]string{
	"reverse engineering": {"Recover the flag from the binary and prove access."},
	"cryptography":        {"Break the cryptographic scheme and recover the flag."},
	"web":                 {"Find and exploit the web vulnerability to recover the flag."},
	"pwn / exploitation":  {"Exploit the binary to gain execution and recover the flag."},
	"forensics":           {"Analyze the artifact and extract the hidden flag."},
}

// suggestedGoals returns one-click goal suggestions for an engagement,
// derived from its task type. Always includes a generic fallback so the
// list is never empty.
func suggestedGoals(engagementID string) []string {
	const generic = "Recover the flag from the target and prove access."
	if adEngagementRe.MatchString(engagementID) {
		return []string{"Compromise the domain and recover the flag from the domain controller.", generic}
	}
	if m := surgicalTaskRe.FindStringSubmatch(engagementID); m != nil {
		if pn, ok := prettyTaskNames[m[1]]; ok {
			if goals, ok := goalsByCategory[pn[1]]; ok {
				return append(append([]string{}, goals...), generic)
			}
		}
	}
	return []string{generic}
}

func titleizeSlug(slug string) string {
	parts := strings.FieldsFunc(slug, func(r rune) bool { return r == '_' || r == '-' })
	for i, p := range parts {
		if p == "" {
			continue
		}
		parts[i] = strings.ToUpper(p[:1]) + p[1:]
	}
	return strings.Join(parts, " ")
}
