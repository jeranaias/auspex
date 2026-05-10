package engagement

import (
	"context"
	"testing"
)

func TestSQLiteStore_TenantScopingFilters(t *testing.T) {
	store := tempStore(t)
	ctx := context.Background()

	// Three engagements: two in tenant-A, one in tenant-B, one
	// with empty tenant (legacy).
	makeEng := func(id, tenant string) Engagement {
		return Engagement{
			ID:              id,
			State:           StateDraft,
			PolicyHash:      "sha256:test",
			PolicySignature: "ed25519:test",
			PolicySignedBy:  "user-jmorgan",
			PolicyVersion:   1,
			Tenant:          tenant,
		}
	}
	for _, eng := range []Engagement{
		makeEng("eng-A1", "tenant-A"),
		makeEng("eng-A2", "tenant-A"),
		makeEng("eng-B1", "tenant-B"),
		makeEng("eng-legacy", ""),
	} {
		if err := store.Create(ctx, eng); err != nil {
			t.Fatalf("create %s: %v", eng.ID, err)
		}
	}

	cases := []struct {
		tenant string
		want   []string
	}{
		{"tenant-A", []string{"eng-A1", "eng-A2"}},
		{"tenant-B", []string{"eng-B1"}},
		{"", []string{"eng-legacy"}},
		{"tenant-nonexistent", []string{}},
	}
	for _, tc := range cases {
		got, err := store.ListByTenant(ctx, tc.tenant)
		if err != nil {
			t.Fatalf("ListByTenant(%q): %v", tc.tenant, err)
		}
		if len(got) != len(tc.want) {
			t.Errorf("ListByTenant(%q): got %d engagements, want %d (%v)",
				tc.tenant, len(got), len(tc.want), tc.want)
			continue
		}
		ids := map[string]bool{}
		for _, e := range got {
			ids[e.ID] = true
		}
		for _, want := range tc.want {
			if !ids[want] {
				t.Errorf("ListByTenant(%q): missing %s", tc.tenant, want)
			}
		}
	}
}

func TestSQLiteStore_GetSurfacesTenant(t *testing.T) {
	store := tempStore(t)
	ctx := context.Background()
	if err := store.Create(ctx, Engagement{
		ID:              "eng-t",
		State:           StateDraft,
		PolicyHash:      "sha256:test",
		PolicySignature: "ed25519:test",
		PolicySignedBy:  "u",
		PolicyVersion:   1,
		Tenant:          "tenant-X",
	}); err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(ctx, "eng-t")
	if err != nil {
		t.Fatal(err)
	}
	if got.Tenant != "tenant-X" {
		t.Errorf("Tenant = %q, want tenant-X", got.Tenant)
	}
}
