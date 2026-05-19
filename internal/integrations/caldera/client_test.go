package caldera

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewClient_RequiresFields(t *testing.T) {
	if _, err := NewClient("", "k"); err == nil {
		t.Error("expected error on empty BaseURL")
	}
	if _, err := NewClient("http://x", ""); err == nil {
		t.Error("expected error on empty APIKey")
	}
	c, err := NewClient("http://x/", "k")
	if err != nil {
		t.Fatal(err)
	}
	if c.BaseURL != "http://x" {
		t.Errorf("BaseURL trailing-slash trim: got %q want http://x", c.BaseURL)
	}
}

func TestClient_Ping_OK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/health" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if r.Header.Get("X-API-KEY") != "test-key" {
			t.Error("X-API-KEY header missing or wrong")
		}
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	c, _ := NewClient(srv.URL, "test-key")
	if err := c.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}
}

func TestClient_Ping_NonOKErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid api key"}`))
	}))
	defer srv.Close()

	c, _ := NewClient(srv.URL, "test-key")
	err := c.Ping(context.Background())
	if err == nil {
		t.Fatal("expected error on 401")
	}
	if !strings.Contains(err.Error(), "401") {
		t.Errorf("error should mention 401: %v", err)
	}
	if !strings.Contains(err.Error(), "invalid api key") {
		t.Errorf("error should include response body: %v", err)
	}
}

func TestClient_ListAgents_ParsesResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[
			{"paw":"abc123","group":"red","platform":"linux","host":"victim","username":"root","privilege":"Elevated","trusted":true},
			{"paw":"def456","group":"red","platform":"linux","host":"target2","username":"www-data","privilege":"User","trusted":false}
		]`))
	}))
	defer srv.Close()

	c, _ := NewClient(srv.URL, "k")
	agents, err := c.ListAgents(context.Background())
	if err != nil {
		t.Fatalf("ListAgents: %v", err)
	}
	if len(agents) != 2 {
		t.Fatalf("want 2 agents, got %d", len(agents))
	}
	if agents[0].Paw != "abc123" || agents[0].Privilege != "Elevated" {
		t.Errorf("unexpected agent 0: %+v", agents[0])
	}
	if agents[1].Hostname != "target2" {
		t.Errorf("unexpected agent 1 hostname: %s", agents[1].Hostname)
	}
}

func TestClient_ListAbilities_AppliesFilters(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("tactic") != "discovery" {
			t.Errorf("tactic filter: got %q want discovery", q.Get("tactic"))
		}
		if q.Get("technique_id") != "T1018" {
			t.Errorf("technique filter: got %q want T1018", q.Get("technique_id"))
		}
		_, _ = w.Write([]byte(`[{"ability_id":"abc","name":"Remote System Discovery","tactic":"discovery","technique_id":"T1018","platforms":["linux"]}]`))
	}))
	defer srv.Close()

	c, _ := NewClient(srv.URL, "k")
	abilities, err := c.ListAbilities(context.Background(), "discovery", "T1018")
	if err != nil {
		t.Fatalf("ListAbilities: %v", err)
	}
	if len(abilities) != 1 || abilities[0].ID != "abc" {
		t.Errorf("unexpected abilities: %+v", abilities)
	}
}

func TestClient_CreateOperation_Defaults(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var got CreateOperationRequest
		_ = json.NewDecoder(r.Body).Decode(&got)
		if got.Group != "red" {
			t.Errorf("Group default not applied: %q", got.Group)
		}
		if got.Planner != "atomic" {
			t.Errorf("Planner default not applied: %q", got.Planner)
		}
		if got.State != "running" {
			t.Errorf("State default not applied: %q", got.State)
		}
		_, _ = w.Write([]byte(`{"id":"op-1","name":"test","adversary":"adv-1","state":"running","group":"red","planner":"atomic","start":"2026-05-18T22:00:00Z"}`))
	}))
	defer srv.Close()

	c, _ := NewClient(srv.URL, "k")
	op, err := c.CreateOperation(context.Background(), CreateOperationRequest{
		Name:      "test",
		Adversary: "adv-1",
		// Group, Planner, State intentionally left empty -- client should apply defaults.
	})
	if err != nil {
		t.Fatalf("CreateOperation: %v", err)
	}
	if op.ID != "op-1" || op.State != "running" {
		t.Errorf("unexpected operation: %+v", op)
	}
}

func TestClient_DispatchAbility_PostsToRightEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/operations/op-1/potential-links" {
			t.Errorf("path mismatch: %s", r.URL.Path)
		}
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		_, _ = w.Write([]byte(`{"id":"lnk-1","ability_id":"abc","paw":"a-paw","status":0,"output":"done"}`))
	}))
	defer srv.Close()

	c, _ := NewClient(srv.URL, "k")
	link, err := c.DispatchAbility(context.Background(), "op-1", "abc", "a-paw")
	if err != nil {
		t.Fatalf("DispatchAbility: %v", err)
	}
	if link.ID != "lnk-1" || link.Status != 0 {
		t.Errorf("unexpected link: %+v", link)
	}
}
