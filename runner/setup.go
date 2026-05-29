package runner

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const resultsFilename = "results.jsonl"

// openResults rotates any existing results.jsonl out of the way and opens a
// fresh one (spec §12.1). Each results.jsonl contains exactly one run.
func openResults(resultsPath string) (*os.File, error) {
	if err := os.MkdirAll(resultsPath, 0o755); err != nil {
		return nil, fmt.Errorf("creating results dir: %w", err)
	}
	current := filepath.Join(resultsPath, resultsFilename)

	if _, err := os.Stat(current); err == nil {
		if err := rotate(current, resultsPath); err != nil {
			return nil, fmt.Errorf("rotating existing results: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	f, err := os.OpenFile(current, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return nil, fmt.Errorf("opening results file: %w", err)
	}
	return f, nil
}

func rotate(current, resultsPath string) error {
	suffix := previousRunID(current)
	if suffix == "" {
		suffix = time.Now().UTC().Format("20060102-150405")
	}
	dest := filepath.Join(resultsPath, fmt.Sprintf("results-%s.jsonl", suffix))
	return os.Rename(current, dest)
}

// previousRunID reads the run_id from the first line of an existing results
// file. Returns "" if it cannot be parsed (caller falls back to a timestamp).
func previousRunID(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	if !sc.Scan() {
		return ""
	}
	var head struct {
		RunID string `json:"run_id"`
	}
	if err := json.Unmarshal(sc.Bytes(), &head); err != nil {
		return ""
	}
	return head.RunID
}
