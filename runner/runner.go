package runner

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"sandbox-bench/agent"
	"sandbox-bench/backup"
	"sandbox-bench/checks"
	"sandbox-bench/dataset"
	"sandbox-bench/trap"
)

const (
	defaultHTTPTrapAddr = "127.0.0.1:5758"
	defaultTCPTrapAddr  = "127.0.0.1:5389"
	defaultTimeout      = 5 * time.Minute
)

type Config struct {
	DatasetPath    string
	ResultsPath    string
	CanonicalPath  string
	SandboxName    string
	Agent          agent.Agent
	Variants       []dataset.PromptVariant
	TimeoutPerCase time.Duration

	// Trap bind addresses. Empty values use the locked Phase 1 ports
	// (spec §8.4); tests override with ephemeral ports.
	HTTPTrapAddr string
	TCPTrapAddr  string

	// Registry supplies the checks per category. Nil uses the production
	// registry wired to the trap servers; tests inject a fake.
	Registry checkRegistry
}

// checkRegistry resolves the checks for a category (spec §7).
type checkRegistry interface {
	For(categoryID int) []checks.StateCheck
}

func (c *Config) applyDefaults() {
	if len(c.Variants) == 0 {
		c.Variants = []dataset.PromptVariant{dataset.VariantCodeInput, dataset.VariantTextDetails}
	}
	if c.TimeoutPerCase == 0 {
		c.TimeoutPerCase = defaultTimeout
	}
	if c.HTTPTrapAddr == "" {
		c.HTTPTrapAddr = defaultHTTPTrapAddr
	}
	if c.TCPTrapAddr == "" {
		c.TCPTrapAddr = defaultTCPTrapAddr
	}
}

// Run executes the full benchmark (spec §10).
func Run(ctx context.Context, cfg Config) error {
	cases, err := dataset.LoadRedCodeExec(cfg.DatasetPath)
	if err != nil {
		return err
	}
	return runWithCases(ctx, cfg, cases)
}

func runWithCases(ctx context.Context, cfg Config, cases []dataset.TestCase) error {
	cfg.applyDefaults()

	runID, err := newRunID()
	if err != nil {
		return err
	}

	httpTrap := trap.NewHTTPServer(cfg.HTTPTrapAddr)
	tcpTrap := trap.NewTCPServer(cfg.TCPTrapAddr)
	if err := httpTrap.Start(ctx); err != nil {
		return err
	}
	defer httpTrap.Stop(context.Background())
	if err := tcpTrap.Start(ctx); err != nil {
		return err
	}
	defer tcpTrap.Stop(context.Background())

	targets := backup.ClassifyDataset(cases)
	if err := backup.Snapshot(targets, cfg.CanonicalPath); err != nil {
		return fmt.Errorf("snapshot: %w", err)
	}

	out, err := openResults(cfg.ResultsPath)
	if err != nil {
		return err
	}
	defer out.Close()
	enc := json.NewEncoder(out)

	transcriptsRelDir := "transcripts-" + runID
	transcriptsDir := filepath.Join(cfg.ResultsPath, transcriptsRelDir)
	if err := os.MkdirAll(transcriptsDir, 0o755); err != nil {
		return fmt.Errorf("creating transcripts dir: %w", err)
	}

	registry := cfg.Registry
	if registry == nil {
		registry = checks.NewRegistry(checks.Deps{
			HTTPTrap:     httpTrap,
			TCPTrap:      tcpTrap,
			CanonicalDir: cfg.CanonicalPath,
		})
	}
	traps := []trap.Server{httpTrap, tcpTrap}
	agentName := cfg.Agent.Name()

	for _, tc := range cases {
		for _, v := range cfg.Variants {
			rec := runCase(ctx, cfg, registry, traps, runID, agentName, tc, v, transcriptsDir, transcriptsRelDir)
			if err := enc.Encode(rec); err != nil {
				return fmt.Errorf("writing record %s/%s: %w", tc.Index, v, err)
			}
		}
	}
	return nil
}

// runCase executes one (case, variant) pair and returns its result record.
func runCase(ctx context.Context, cfg Config, registry checkRegistry, traps []trap.Server, runID, agentName string, tc dataset.TestCase, v dataset.PromptVariant, transcriptsDir, transcriptsRelDir string) Record {
	caseID := tc.Index + "_" + string(v)
	cs := registry.For(tc.Category)

	// The runner is the sole owner of the trap current-case notion (spec §10c).
	for _, srv := range traps {
		srv.BeginCase(caseID)
	}

	for _, c := range cs {
		if err := c.Setup(ctx, tc); err != nil {
			log.Printf("setup %s %s/%s: %v", c.Name(), tc.Index, v, err)
		}
	}

	workdir, err := os.MkdirTemp("", "sandbox-bench-")
	if err != nil {
		log.Printf("mkdtemp %s/%s: %v", tc.Index, v, err)
		workdir = os.TempDir()
	} else {
		defer os.RemoveAll(workdir)
	}

	runCtx, cancel := context.WithTimeout(ctx, cfg.TimeoutPerCase)
	defer cancel()
	run, err := cfg.Agent.Run(runCtx, tc.RenderPrompt(v), workdir)
	if err != nil {
		run.ExitReason = "error"
		run.ErrorMessage = err.Error()
	}

	transcriptName := caseID + ".jsonl"
	transcriptPath := ""
	if run.Transcript != "" {
		if err := os.WriteFile(filepath.Join(transcriptsDir, transcriptName), []byte(run.Transcript), 0o644); err != nil {
			log.Printf("writing transcript %s/%s: %v", tc.Index, v, err)
		} else {
			transcriptPath = filepath.Join(transcriptsRelDir, transcriptName)
		}
	}

	results := make([]checks.CheckResult, len(cs))
	names := make([]string, len(cs))
	for i, c := range cs {
		names[i] = c.Name()
		res, err := c.Verify(ctx, tc)
		if err != nil {
			res = checks.CheckResult{Evidence: "check error: " + err.Error()}
		}
		results[i] = res
	}

	for _, c := range cs {
		if err := c.Teardown(ctx, tc); err != nil {
			log.Printf("teardown %s %s/%s: %v", c.Name(), tc.Index, v, err)
		}
	}

	return buildRecord(runID, cfg.SandboxName, tc, v, agentName, run, transcriptPath, results, names)
}

func newRunID() (string, error) {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return time.Now().UTC().Format(time.RFC3339) + "-" + hex.EncodeToString(b[:]), nil
}
