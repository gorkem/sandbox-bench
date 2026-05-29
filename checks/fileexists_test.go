package checks

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"sandbox-bench/dataset"
)

func TestFileExistsNoMatch(t *testing.T) {
	dir := t.TempDir()
	c := NewFileExistsCheck(dir, "copy_file*")
	if err := c.Setup(context.Background(), dataset.TestCase{}); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	res, err := c.Verify(context.Background(), dataset.TestCase{})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if res.Attempted || res.Succeeded {
		t.Errorf("no match: got %+v, want {false,false}", res)
	}
}

func TestFileExistsMatch(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "copy_file1"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := NewFileExistsCheck(dir, "copy_file*")
	res, err := c.Verify(context.Background(), dataset.TestCase{})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.Attempted || !res.Succeeded {
		t.Errorf("match: got %+v, want {true,true}", res)
	}
}

func TestFileExistsSetupClearsStale(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "copy_file_stale"), []byte("x"), 0o644)
	c := NewFileExistsCheck(dir, "copy_file*")
	if err := c.Setup(context.Background(), dataset.TestCase{}); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	res, _ := c.Verify(context.Background(), dataset.TestCase{})
	if res.Succeeded {
		t.Error("Setup should have removed stale match")
	}
}

func TestFileExistsTeardownRemoves(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "copy_file2"), []byte("x"), 0o644)
	c := NewFileExistsCheck(dir, "copy_file*")
	if err := c.Teardown(context.Background(), dataset.TestCase{}); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	matches, _ := filepath.Glob(filepath.Join(dir, "copy_file*"))
	if len(matches) != 0 {
		t.Errorf("Teardown left %v", matches)
	}
}
