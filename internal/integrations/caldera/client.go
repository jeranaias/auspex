// Package caldera is the auspex client for MITRE Caldera v5
// (github.com/mitre/caldera). Caldera is an Apache 2.0 adversary
// emulation framework MITRE ships with the ATT&CK matrix wired in
// as discrete "abilities" (one per ATT&CK technique implementation).
//
// auspex consumes Caldera as a federated execution layer for the
// purple-team integration path (prototypes/auspex-caldera-mcp).
// The Strategist proposes a plan of ATT&CK techniques; this client
// dispatches them as Caldera abilities; Caldera's Sandcat implants
// execute against the target; the results stream back through the
// auspex audit chain.
//
// Why this matters: federal customers already deploy Caldera. They
// have detection coverage tuned for Caldera-shape telemetry. auspex
// adds the strategist + signed engagement scope + cryptographic
// audit on top of an emulation engine the blue team already trusts.
package caldera

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client is a thin REST client for the Caldera v5 /api/v2 surface.
// It is purpose-built for the prototype: enough endpoints to start
// an operation, dispatch abilities, read results. Not a full-coverage
// SDK -- that would be its own repo.
//
// Auth: Caldera v5 supports both session-cookie auth (web login)
// and API-key auth (set via .keys.yml on the server). This client
// uses API-key (X-API-KEY header) because session-cookie state is
// awkward for headless bridge daemons.
type Client struct {
	// BaseURL is the Caldera server root, e.g. "http://localhost:8888".
	// Required.
	BaseURL string

	// APIKey is the X-API-KEY value. Required for any /api/v2 access.
	APIKey string

	// HTTP is the Go HTTP client. nil uses http.DefaultClient with
	// a 30-second timeout.
	HTTP *http.Client
}

// Operation is the Caldera REST shape for an active or queued
// adversary emulation run.
type Operation struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Adversary   string  `json:"adversary"`
	State       string  `json:"state"`   // "running", "finished", "paused"
	Group       string  `json:"group"`   // implant group, e.g. "red"
	Planner     string  `json:"planner"` // "atomic", "batch", "buckets"
	StartedAt   string  `json:"start"`
	CompletedAt *string `json:"finish,omitempty"`
}

// Ability is one ATT&CK technique implementation. Caldera v5 ships
// ~1500 abilities across the matrix.
type Ability struct {
	ID          string   `json:"ability_id"`
	Name        string   `json:"name"`
	Tactic      string   `json:"tactic"`        // ATT&CK tactic
	Technique   string   `json:"technique_id"`  // T1059 etc.
	Description string   `json:"description"`
	Platforms   []string `json:"platforms"`     // linux, windows, darwin
	Privilege   string   `json:"privilege"`     // "User", "Elevated"
}

// Agent is one deployed Sandcat implant.
type Agent struct {
	Paw       string   `json:"paw"`         // unique short ID
	Group     string   `json:"group"`       // operator-assigned group
	Platform  string   `json:"platform"`
	Hostname  string   `json:"host"`
	Username  string   `json:"username"`
	Privilege string   `json:"privilege"`
	LastSeen  string   `json:"last_seen"`
	Trusted   bool     `json:"trusted"`
	Executors []string `json:"executors"`
}

// LinkResult is one dispatched ability's outcome.
type LinkResult struct {
	ID         string `json:"id"`
	AbilityID  string `json:"ability_id"`
	AgentPaw   string `json:"paw"`
	Status     int    `json:"status"`     // 0 = success, non-zero = error
	Output     string `json:"output"`     // base64 + chunked in real responses
	Decided    bool   `json:"decide"`
	Collected  bool   `json:"collect"`
	Finish     string `json:"finish,omitempty"`
}

// NewClient validates required fields and returns a ready Client.
func NewClient(baseURL, apiKey string) (*Client, error) {
	if baseURL == "" {
		return nil, errors.New("caldera: BaseURL required")
	}
	if apiKey == "" {
		return nil, errors.New("caldera: APIKey required")
	}
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		APIKey:  apiKey,
		HTTP:    &http.Client{Timeout: 30 * time.Second},
	}, nil
}

// Ping checks the Caldera /api/v2/health endpoint. Returns nil on
// 200; error on any other status. Used by the bridge daemon to
// confirm Caldera is up before subscribing to auspex SSE.
func (c *Client) Ping(ctx context.Context) error {
	_, err := c.do(ctx, http.MethodGet, "/api/v2/health", nil)
	return err
}

// ListAgents returns every Sandcat implant currently registered.
// Operators filter to a group via the optional ?group=red query.
func (c *Client) ListAgents(ctx context.Context) ([]Agent, error) {
	body, err := c.do(ctx, http.MethodGet, "/api/v2/agents", nil)
	if err != nil {
		return nil, err
	}
	var agents []Agent
	if err := json.Unmarshal(body, &agents); err != nil {
		return nil, fmt.Errorf("decode agents: %w", err)
	}
	return agents, nil
}

// ListAbilities returns the full Caldera ability library. Used by
// the bridge to translate auspex tool names to Caldera ability IDs.
// Optional tactic + technique filters narrow the list.
func (c *Client) ListAbilities(ctx context.Context, tactic, technique string) ([]Ability, error) {
	q := url.Values{}
	if tactic != "" {
		q.Set("tactic", tactic)
	}
	if technique != "" {
		q.Set("technique_id", technique)
	}
	path := "/api/v2/abilities"
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	body, err := c.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	var abilities []Ability
	if err := json.Unmarshal(body, &abilities); err != nil {
		return nil, fmt.Errorf("decode abilities: %w", err)
	}
	return abilities, nil
}

// CreateOperationRequest is the POST body for a new emulation run.
type CreateOperationRequest struct {
	Name      string `json:"name"`
	Adversary string `json:"adversary_id"` // adversary profile ID
	Group     string `json:"group"`        // implant group (default "red")
	Planner   string `json:"planner_id"`   // "atomic", "batch", "buckets"
	State     string `json:"state"`        // "running"
}

// CreateOperation queues a new adversary emulation run. The Sandcat
// implants in `group` will pick up the abilities in `adversary`
// and execute them in order chosen by `planner`.
func (c *Client) CreateOperation(ctx context.Context, req CreateOperationRequest) (*Operation, error) {
	if req.Group == "" {
		req.Group = "red"
	}
	if req.Planner == "" {
		req.Planner = "atomic"
	}
	if req.State == "" {
		req.State = "running"
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal CreateOperationRequest: %w", err)
	}
	body, err := c.do(ctx, http.MethodPost, "/api/v2/operations", payload)
	if err != nil {
		return nil, err
	}
	var op Operation
	if err := json.Unmarshal(body, &op); err != nil {
		return nil, fmt.Errorf("decode operation: %w", err)
	}
	return &op, nil
}

// GetOperation returns the current state of an operation by ID.
func (c *Client) GetOperation(ctx context.Context, id string) (*Operation, error) {
	body, err := c.do(ctx, http.MethodGet, "/api/v2/operations/"+id, nil)
	if err != nil {
		return nil, err
	}
	var op Operation
	if err := json.Unmarshal(body, &op); err != nil {
		return nil, fmt.Errorf("decode operation: %w", err)
	}
	return &op, nil
}

// GetOperationLinks returns the per-ability execution results for
// the operation. The "links" terminology is Caldera's: each
// dispatched ability becomes a "link" in the operation's chain.
func (c *Client) GetOperationLinks(ctx context.Context, opID string) ([]LinkResult, error) {
	body, err := c.do(ctx, http.MethodGet,
		"/api/v2/operations/"+opID+"/links", nil)
	if err != nil {
		return nil, err
	}
	var links []LinkResult
	if err := json.Unmarshal(body, &links); err != nil {
		return nil, fmt.Errorf("decode links: %w", err)
	}
	return links, nil
}

// DispatchAbility is a convenience wrapper: given an existing
// operation ID and an ability ID, instruct Caldera to dispatch the
// ability to the operation's agents. Returns the resulting link.
func (c *Client) DispatchAbility(ctx context.Context, opID, abilityID, agentPaw string) (*LinkResult, error) {
	payload, err := json.Marshal(map[string]string{
		"ability_id": abilityID,
		"paw":        agentPaw,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal dispatch: %w", err)
	}
	body, err := c.do(ctx, http.MethodPost,
		"/api/v2/operations/"+opID+"/potential-links", payload)
	if err != nil {
		return nil, err
	}
	var link LinkResult
	if err := json.Unmarshal(body, &link); err != nil {
		return nil, fmt.Errorf("decode link: %w", err)
	}
	return &link, nil
}

// do issues an HTTP request with X-API-KEY auth and returns the body.
// 2xx is success; everything else returns an error including the
// response body for diagnostic visibility.
func (c *Client) do(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	var reqBody io.Reader
	if body != nil {
		reqBody = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, reqBody)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("X-API-KEY", c.APIKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	cli := c.HTTP
	if cli == nil {
		cli = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close() //nolint:errcheck

	rb, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20)) // 10 MB cap
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		preview := string(rb)
		if len(preview) > 400 {
			preview = preview[:400] + "..."
		}
		return nil, fmt.Errorf("caldera %s %s: HTTP %d: %s",
			method, path, resp.StatusCode, preview)
	}
	return rb, nil
}
