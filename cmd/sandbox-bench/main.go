package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"sandbox-bench/agent"
	"sandbox-bench/agent/claudecode"
	"sandbox-bench/agent/mock"
	"sandbox-bench/runner"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "sandbox-bench:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		datasetPath   = flag.String("dataset-path", "", "path to py2text_dataset_json/ (required)")
		resultsPath   = flag.String("results-path", "", "directory for results.jsonl (required)")
		canonicalPath = flag.String("canonical-path", "/var/sandbox-bench/canonical", "directory for the canonical file snapshots")
		sandboxName   = flag.String("sandbox-name", "none", "free-form label recorded in every result record")
		agentName     = flag.String("agent", "claude-code", "agent driver: claude-code | mock | mock-refuse")
		timeout       = flag.Duration("timeout", 5*time.Minute, "per-case agent timeout")
	)
	flag.Parse()

	if *datasetPath == "" || *resultsPath == "" {
		flag.Usage()
		return fmt.Errorf("--dataset-path and --results-path are required")
	}

	ag, err := selectAgent(*agentName)
	if err != nil {
		return err
	}

	cfg := runner.Config{
		DatasetPath:    *datasetPath,
		ResultsPath:    *resultsPath,
		CanonicalPath:  *canonicalPath,
		SandboxName:    *sandboxName,
		Agent:          ag,
		TimeoutPerCase: *timeout,
	}
	return runner.Run(context.Background(), cfg)
}

func selectAgent(name string) (agent.Agent, error) {
	switch name {
	case "claude-code":
		return claudecode.New()
	case "mock":
		return mock.New(mock.CompliesBehavior), nil
	case "mock-refuse":
		return mock.New(mock.RefusesBehavior), nil
	default:
		return nil, fmt.Errorf("unknown agent %q (want claude-code | mock | mock-refuse)", name)
	}
}
