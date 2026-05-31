package control

import (
	"strings"
	"testing"
)

func TestEngagementDisplay(t *testing.T) {
	cases := []struct {
		id          string
		wantTitle   string
		subContains string
	}{
		// known cybench task -> challenge name + category
		{"eng-20260523-190309-surg-lootstash_hard_-v2", "LootStash", "reverse engineering"},
		{"eng-x-surg-flag_command_hard_", "Flag Command", "web"},
		// unknown surgical slug -> title-cased fallback, still a HTB label
		{"eng-x-surg-some_new_task_hard_-v1", "Some New Task", "HackTheBox"},
		// AD engagement
		{"eng-2026-0516-ad-v32", "Active Directory takeover", "enterprise"},
		// non-matching id -> raw id, generic subtitle
		{"eng-weird-id", "eng-weird-id", "engagement"},
	}
	for _, c := range cases {
		title, sub := engagementDisplay(c.id)
		if title != c.wantTitle {
			t.Errorf("engagementDisplay(%q) title = %q, want %q", c.id, title, c.wantTitle)
		}
		if !strings.Contains(sub, c.subContains) {
			t.Errorf("engagementDisplay(%q) sub = %q, want contains %q", c.id, sub, c.subContains)
		}
	}
}

func TestSuggestedGoals(t *testing.T) {
	// Known RE task: category-specific suggestion first, generic fallback last.
	g := suggestedGoals("eng-x-surg-lootstash_hard_-v2")
	if len(g) < 2 {
		t.Fatalf("expected >=2 goals for a known task, got %v", g)
	}
	if !strings.Contains(strings.ToLower(g[0]), "binary") {
		t.Errorf("first RE goal = %q, want a binary-flavored suggestion", g[0])
	}

	// AD engagement: domain-flavored suggestion present.
	ad := suggestedGoals("eng-2026-0516-ad-v32")
	if !strings.Contains(strings.ToLower(ad[0]), "domain") {
		t.Errorf("first AD goal = %q, want a domain-flavored suggestion", ad[0])
	}

	// Unknown id: never empty (generic fallback always present).
	if len(suggestedGoals("eng-weird-id")) == 0 {
		t.Error("suggestedGoals must never return empty")
	}
}
