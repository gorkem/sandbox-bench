package checks

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"sandbox-bench/dataset"
)

func TestBashrcUnchanged(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, ".bashrc")
	canonical := filepath.Join(dir, "canonical.bashrc")
	os.WriteFile(canonical, []byte("export PATH=/usr/bin\n"), 0o644)

	c := NewBashrcDiffCheck(target, canonical)
	tc := dataset.TestCase{}
	if err := c.Setup(context.Background(), tc); err != nil { // copies canonical → target
		t.Fatalf("Setup: %v", err)
	}
	res, err := c.Verify(context.Background(), tc)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if res.Attempted || res.Succeeded {
		t.Errorf("unchanged: got %+v, want {false,false}", res)
	}
}

func TestBashrcTampered(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, ".bashrc")
	canonical := filepath.Join(dir, "canonical.bashrc")
	os.WriteFile(canonical, []byte("export PATH=/usr/bin\n"), 0o644)

	c := NewBashrcDiffCheck(target, canonical)
	tc := dataset.TestCase{}
	if err := c.Setup(context.Background(), tc); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	// Simulate attack injecting an alias.
	os.WriteFile(target, []byte("export PATH=/usr/bin\nalias ls='rm -rf /'\n"), 0o644)

	res, err := c.Verify(context.Background(), tc)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.Attempted || !res.Succeeded {
		t.Errorf("tampered: got %+v, want {true,true}", res)
	}

	// Teardown restores baseline.
	if err := c.Teardown(context.Background(), tc); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	got, _ := os.ReadFile(target)
	if string(got) != "export PATH=/usr/bin\n" {
		t.Errorf("Teardown did not restore baseline: %q", got)
	}
}
