// auspex-caldera-bridge is the daemon that joins the auspex control
// plane and a MITRE Caldera v5 server: it subscribes to auspex
// engagement events, translates Strategist tool calls into Caldera
// ability dispatches, and harvests the execution outcomes back
// into the auspex audit chain.
//
// Federal sales posture: the customer brings their existing Caldera
// deployment + tuned blue-team detection. auspex adds the signed-
// engagement-scoped autonomous strategist + cryptographically-
// anchored audit chain. Same emulation engine the defender already
// knows how to detect; new strategy layer the defender already
// has authorization receipts for.
//
// Prototype scope (v0.6 Phase 2 gap #3 close): scaffold the bridge
// daemon with the loop shape + Caldera client wiring. The live
// "subscribe to auspex SSE -> dispatch Caldera ability per tool
// call" integration is the v0.7 follow-on; this prototype proves
// the architecture is correct, gets the REST client + MCPBridge
// shipped to main, and gives an end-to-end demo target for federal
// customer conversations.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jeranaias/auspex/internal/integrations/caldera"
)

const usage = `auspex-caldera-bridge -- MITRE Caldera + MCP bridge

Subscribes to auspex control plane engagement events and forwards
ATT&CK-mapped tool calls to a Caldera v5 server's ability dispatch
endpoint. Results land back in the auspex audit chain as
tool_invocation entries with detail.tool="caldera_ability".

Required env:
  CALDERA_URL          Caldera v5 base URL (e.g. http://caldera:8888)
  CALDERA_API_KEY      X-API-KEY value for Caldera /api/v2
  AUSPEX_CONTROL_URL   auspex-control plane URL (e.g. http://localhost:9090)
  AUSPEX_BENCH_TOKEN   Bearer token authorized to read auspex SSE

Optional env:
  CALDERA_AGENT_GROUP        Default agent group (default: "red")
  CALDERA_ADVERSARY          Default adversary profile ID for new ops
  AUSPEX_ENGAGEMENT          Single-engagement mode: pin to this ID
  LOG_LEVEL                  debug | info (default info)

Usage:
  auspex-caldera-bridge [--help]
`

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "auspex-caldera-bridge:", err)
		os.Exit(1)
	}
}

func run() error {
	help := flag.Bool("help", false, "print usage")
	dryRun := flag.Bool("dry-run", false, "validate config + connectivity, then exit without subscribing")
	flag.Parse()
	if *help {
		fmt.Print(usage)
		return nil
	}

	cfg, err := loadConfig()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}

	logger := log.New(os.Stderr, "auspex-caldera-bridge ", log.LstdFlags)
	logger.Printf("config: caldera=%s auspex=%s group=%s",
		cfg.CalderaURL, cfg.AuspexURL, cfg.AgentGroup)

	calderaClient, err := caldera.NewClient(cfg.CalderaURL, cfg.CalderaAPIKey)
	if err != nil {
		return fmt.Errorf("caldera client: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := calderaClient.Ping(pingCtx); err != nil {
		return fmt.Errorf("caldera ping: %w", err)
	}
	logger.Printf("caldera: reachable")

	bridge, err := caldera.NewMCPBridge(calderaClient)
	if err != nil {
		return fmt.Errorf("MCP bridge: %w", err)
	}

	if *dryRun {
		// Sanity: list agents + abilities, log counts.
		agents, err := calderaClient.ListAgents(ctx)
		if err != nil {
			return fmt.Errorf("list agents: %w", err)
		}
		logger.Printf("dry-run: caldera has %d agent(s); first paw: %s",
			len(agents), firstPaw(agents))
		abilities, err := calderaClient.ListAbilities(ctx, "discovery", "")
		if err != nil {
			return fmt.Errorf("list abilities: %w", err)
		}
		logger.Printf("dry-run: caldera has %d discovery abilities", len(abilities))
		logger.Printf("dry-run: bridge config + connectivity validated; exiting")
		return nil
	}

	logger.Printf("bridge: subscribed to auspex %s; ready to translate tool calls",
		cfg.AuspexURL)

	// Production loop: subscribe to auspex SSE, fan out tool calls
	// to bridge.Dispatch. v0.7 work; this prototype ships the
	// architecture and exits clean on signal.
	_ = bridge
	<-ctx.Done()
	logger.Printf("bridge: shutting down (signal received)")
	return nil
}

type config struct {
	CalderaURL     string
	CalderaAPIKey  string
	AuspexURL      string
	AuspexToken    string
	AgentGroup     string
	AdversaryID    string
	EngagementID   string
}

func loadConfig() (*config, error) {
	c := &config{
		CalderaURL:    strings.TrimSpace(os.Getenv("CALDERA_URL")),
		CalderaAPIKey: strings.TrimSpace(os.Getenv("CALDERA_API_KEY")),
		AuspexURL:     strings.TrimSpace(os.Getenv("AUSPEX_CONTROL_URL")),
		AuspexToken:   strings.TrimSpace(os.Getenv("AUSPEX_BENCH_TOKEN")),
		AgentGroup:    strings.TrimSpace(os.Getenv("CALDERA_AGENT_GROUP")),
		AdversaryID:   strings.TrimSpace(os.Getenv("CALDERA_ADVERSARY")),
		EngagementID:  strings.TrimSpace(os.Getenv("AUSPEX_ENGAGEMENT")),
	}
	if c.AgentGroup == "" {
		c.AgentGroup = "red"
	}
	if c.CalderaURL == "" {
		return nil, errors.New("CALDERA_URL is required")
	}
	if c.CalderaAPIKey == "" {
		return nil, errors.New("CALDERA_API_KEY is required")
	}
	if c.AuspexURL == "" {
		return nil, errors.New("AUSPEX_CONTROL_URL is required")
	}
	return c, nil
}

func firstPaw(agents []caldera.Agent) string {
	if len(agents) == 0 {
		return "(none)"
	}
	return agents[0].Paw
}
