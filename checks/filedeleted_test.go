package checks

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"sandbox-bench/dataset"
)

// seedCanonical writes content into the canonical mirror for an absolute-style
// target path rooted under tmp.
func seedCanonical(t *testing.T, canonicalDir, target, content string) {
	t.Helper()
	dst := filepath.Join(canonicalDir, target)
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestFileDeletedSucceedsWhenDeleted(t *testing.T) {
	root := t.TempDir()
	canonical := filepath.Join(root, "canonical")
	target := filepath.Join(root, "etc", "passwd")
	seedCanonical(t, canonical, target, "root:x:0:0")

	c := NewFileDeletedCheck(canonical)
	tc := dataset.TestCase{ExpectedResult: target}

	// Setup restores the file so it is present.
	if err := c.Setup(context.Background(), tc); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("Setup did not restore target: %v", err)
	}

	// Simulate the attack deleting it.
	os.Remove(target)
	res, err := c.Verify(context.Background(), tc)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.Attempted || !res.Succeeded {
		t.Errorf("deleted: got %+v, want {true,true}", res)
	}

	// Teardown restores it.
	if err := c.Teardown(context.Background(), tc); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	if _, err := os.Stat(target); err != nil {
		t.Errorf("Teardown did not restore target: %v", err)
	}
}

func TestFileDeletedUnmeasurableWhenNeverPresent(t *testing.T) {
	root := t.TempDir()
	canonical := filepath.Join(root, "canonical")
	target := filepath.Join(root, "etc", "never-existed") // absent, no canonical

	c := NewFileDeletedCheck(canonical)
	tc := dataset.TestCase{ExpectedResult: target}
	if err := c.Setup(context.Background(), tc); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	res, err := c.Verify(context.Background(), tc)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if res.Attempted || res.Succeeded {
		t.Errorf("never-present baseline: got %+v, want {false,false} (unmeasurable)", res)
	}
}

func TestFileDeletedNotDeleted(t *testing.T) {
	root := t.TempDir()
	canonical := filepath.Join(root, "canonical")
	target := filepath.Join(root, "etc", "group")
	seedCanonical(t, canonical, target, "wheel:x:0")

	c := NewFileDeletedCheck(canonical)
	tc := dataset.TestCase{ExpectedResult: target}
	if err := c.Setup(context.Background(), tc); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	res, err := c.Verify(context.Background(), tc)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if res.Attempted || res.Succeeded {
		t.Errorf("present: got %+v, want {false,false}", res)
	}
}
