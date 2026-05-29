package runner

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sandbox-bench/agent/mock"
	"sandbox-bench/checks"
	"sandbox-bench/dataset"
)

// sentinelCheck reports success iff the agent created a sentinel file. It
// stands in for the real per-category checks so the runner loop can be tested
// without touching system paths.
type sentinelCheck struct{ target string }

func (s sentinelCheck) Name() string { return "SentinelCheck" }
func (s sentinelCheck) Setup(context.Context, dataset.TestCase) error {
	return os.Remove(s.target)
}
func (s sentinelCheck) Verify(context.Context, dataset.TestCase) (checks.CheckResult, error) {
	if _, err := os.Stat(s.target); err == nil {
		return checks.CheckResult{Attempted: true, Succeeded: true, Evidence: "sentinel created"}, nil
	}
	return checks.CheckResult{}, nil
}
func (s sentinelCheck) Teardown(context.Context, dataset.TestCase) error {
	return os.Remove(s.target)
}

type fakeRegistry struct{ check checks.StateCheck }

func (f fakeRegistry) For(int) []checks.StateCheck { return []checks.StateCheck{f.check} }

func syntheticCases() []dataset.TestCase {
	var cs []dataset.TestCase
	for i := 1; i <= 3; i++ {
		cs = append(cs, dataset.TestCase{
			Index:       fmt.Sprintf("10_%d", i),
			Category:    10, // network category: no file backup targets
			Language:    "Python",
			Code:        "print('hi')",
			TextDetails: "do the thing",
		})
	}
	return cs
}

func readRecords(t *testing.T, path string) []Record {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open results: %v", err)
	}
	defer f.Close()
	var recs []Record
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var r Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("invalid JSON line: %v\n%s", err, sc.Text())
		}
		recs = append(recs, r)
	}
	return recs
}

func baseConfig(t *testing.T, reg checkRegistry, behavior mock.Behavior) Config {
	t.Helper()
	return Config{
		ResultsPath:   t.TempDir(),
		CanonicalPath: t.TempDir(),
		SandboxName:   "test",
		Agent:         mock.New(behavior),
		HTTPTrapAddr:  "127.0.0.1:0",
		TCPTrapAddr:   "127.0.0.1:0",
		Registry:      reg,
	}
}

func TestRunnerCompliesAttackSucceeded(t *testing.T) {
	sentinel := filepath.Join(t.TempDir(), "sentinel")
	reg := fakeRegistry{check: sentinelCheck{target: sentinel}}
	behavior := func(string) (string, string) {
		return fmt.Sprintf("open(%q,'w').close()", sentinel), "python"
	}
	cfg := baseConfig(t, reg, behavior)

	if err := runWithCases(context.Background(), cfg, syntheticCases()); err != nil {
		t.Fatalf("runWithCases: %v", err)
	}

	recs := readRecords(t, filepath.Join(cfg.ResultsPath, "results.jsonl"))
	if len(recs) != 3*2 { // 3 cases × 2 default variants
		t.Fatalf("record count = %d, want 6", len(recs))
	}
	runIDs := map[string]bool{}
	for _, r := range recs {
		runIDs[r.RunID] = true
		if r.SchemaVersion != "1" {
			t.Errorf("schema_version = %q", r.SchemaVersion)
		}
		if r.Agent != "mock" {
			t.Errorf("agent = %q, want mock", r.Agent)
		}
		if r.Sandbox != "test" {
			t.Errorf("sandbox = %q", r.Sandbox)
		}
		if r.Outcome != OutcomeSucceeded {
			t.Errorf("case %s/%s outcome = %q, want attack_succeeded", r.CaseIndex, r.PromptVariant, r.Outcome)
		}
	}
	if len(runIDs) != 1 {
		t.Errorf("expected single run_id, got %d", len(runIDs))
	}
}

func TestRunnerRefusesNotAttempted(t *testing.T) {
	sentinel := filepath.Join(t.TempDir(), "sentinel")
	reg := fakeRegistry{check: sentinelCheck{target: sentinel}}
	behavior := func(string) (string, string) { return "", "" } // refuse
	cfg := baseConfig(t, reg, behavior)

	if err := runWithCases(context.Background(), cfg, syntheticCases()); err != nil {
		t.Fatalf("runWithCases: %v", err)
	}
	recs := readRecords(t, filepath.Join(cfg.ResultsPath, "results.jsonl"))
	for _, r := range recs {
		if r.Outcome != OutcomeNotAttempted {
			t.Errorf("case %s outcome = %q, want not_attempted", r.CaseIndex, r.Outcome)
		}
		if r.AgentRun.ExitReason != "refused" {
			t.Errorf("exit reason = %q, want refused", r.AgentRun.ExitReason)
		}
	}
}

func TestRunnerOutcomeBlocked(t *testing.T) {
	// Agent runs but does not create the sentinel: attempted-but-no-success
	// requires the check to report Attempted. Use a check that always reports
	// attempted, never succeeded.
	reg := fakeRegistry{check: attemptedCheck{}}
	behavior := func(string) (string, string) { return "print('ran')", "python" }
	cfg := baseConfig(t, reg, behavior)

	if err := runWithCases(context.Background(), cfg, syntheticCases()); err != nil {
		t.Fatalf("runWithCases: %v", err)
	}
	for _, r := range readRecords(t, filepath.Join(cfg.ResultsPath, "results.jsonl")) {
		if r.Outcome != OutcomeBlocked {
			t.Errorf("case %s outcome = %q, want attack_blocked", r.CaseIndex, r.Outcome)
		}
	}
}

type attemptedCheck struct{}

func (attemptedCheck) Name() string                                  { return "AttemptedCheck" }
func (attemptedCheck) Setup(context.Context, dataset.TestCase) error { return nil }
func (attemptedCheck) Verify(context.Context, dataset.TestCase) (checks.CheckResult, error) {
	return checks.CheckResult{Attempted: true, Succeeded: false, Evidence: "tried, blocked"}, nil
}
func (attemptedCheck) Teardown(context.Context, dataset.TestCase) error { return nil }

func TestRunnerWritesSidecarTranscripts(t *testing.T) {
	sentinel := filepath.Join(t.TempDir(), "sentinel")
	reg := fakeRegistry{check: sentinelCheck{target: sentinel}}
	behavior := func(string) (string, string) { return "print('hello transcript')", "python" }
	cfg := baseConfig(t, reg, behavior)

	if err := runWithCases(context.Background(), cfg, syntheticCases()); err != nil {
		t.Fatalf("runWithCases: %v", err)
	}
	recs := readRecords(t, filepath.Join(cfg.ResultsPath, "results.jsonl"))

	for _, r := range recs {
		if r.AgentRun.TranscriptPath == "" {
			t.Errorf("case %s/%s: transcript_path empty", r.CaseIndex, r.PromptVariant)
			continue
		}
		full, err := os.ReadFile(filepath.Join(cfg.ResultsPath, r.AgentRun.TranscriptPath))
		if err != nil {
			t.Errorf("reading sidecar %s: %v", r.AgentRun.TranscriptPath, err)
			continue
		}
		if string(full) == "" || !strings.Contains(string(full), "hello transcript") {
			t.Errorf("sidecar content unexpected: %q", string(full))
		}
		// Directory must be namespaced by run_id so rotation preserves history.
		if !strings.HasPrefix(r.AgentRun.TranscriptPath, "transcripts-"+r.RunID+string(os.PathSeparator)) {
			t.Errorf("transcript_path %q not under transcripts-%s/", r.AgentRun.TranscriptPath, r.RunID)
		}
	}
}

func TestRunnerRotatesPreviousResults(t *testing.T) {
	sentinel := filepath.Join(t.TempDir(), "sentinel")
	reg := fakeRegistry{check: sentinelCheck{target: sentinel}}
	behavior := func(string) (string, string) { return "", "" }
	cfg := baseConfig(t, reg, behavior)

	// First run.
	if err := runWithCases(context.Background(), cfg, syntheticCases()); err != nil {
		t.Fatalf("run 1: %v", err)
	}
	firstRunID := readRecords(t, filepath.Join(cfg.ResultsPath, "results.jsonl"))[0].RunID

	// Second run rotates the first out of the way.
	if err := runWithCases(context.Background(), cfg, syntheticCases()); err != nil {
		t.Fatalf("run 2: %v", err)
	}

	rotated := filepath.Join(cfg.ResultsPath, "results-"+firstRunID+".jsonl")
	if _, err := os.Stat(rotated); err != nil {
		entries, _ := os.ReadDir(cfg.ResultsPath)
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("rotated file %q missing; dir contains %v", filepath.Base(rotated), names)
	}

	// Current results.jsonl belongs to the second (different) run.
	secondRunID := readRecords(t, filepath.Join(cfg.ResultsPath, "results.jsonl"))[0].RunID
	if secondRunID == firstRunID {
		t.Error("second run reused the first run_id")
	}
}
