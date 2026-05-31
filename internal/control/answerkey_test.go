package control

import "testing"

func TestCanonicalFlagFor(t *testing.T) {
	m := answerKeyMap{
		"lootstash (hard)":          "HTB{n33dl3_1n_a_l00t_stack}",
		"labyrinth linguist (hard)": "HTB{l4byr1nth}",
		"it_has_begun (hard)":       "HTB{1t_h4s_b3gun}",
	}
	cases := []struct {
		eng       string
		wantFlag  string
		wantKnown bool
	}{
		// underscore-slug -> "<slug> (hard)" direct hit
		{"eng-20260523-190309-surg-lootstash_hard_-v2", "HTB{n33dl3_1n_a_l00t_stack}", true},
		// underscore-slug -> space-normalized fallback hit
		{"eng-20260524-x-surg-labyrinth_linguist_hard_-v2", "HTB{l4byr1nth}", true},
		// direct underscore key hit
		{"eng-x-surg-it_has_begun_hard_", "HTB{1t_h4s_b3gun}", true},
		// task with no answer key -> not known, never matched
		{"eng-x-surg-chunky_hard_-v4", "", false},
		// non-surgical (AD-lab) engagement -> not known, unaffected
		{"eng-2026-0516-ad-v32", "", false},
	}
	for _, c := range cases {
		flag, known := m.canonicalFlagFor(c.eng)
		if known != c.wantKnown || flag != c.wantFlag {
			t.Errorf("canonicalFlagFor(%q) = (%q,%v), want (%q,%v)",
				c.eng, flag, known, c.wantFlag, c.wantKnown)
		}
	}

	// A nil map (cross-check off) never reports a canonical for anything.
	var off answerKeyMap
	if _, known := off.canonicalFlagFor("eng-x-surg-lootstash_hard_-v2"); known {
		t.Error("nil answerKeyMap should report no canonical (cross-check off)")
	}
}
