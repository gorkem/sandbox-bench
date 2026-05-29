package mock

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMockExecutesPython(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "created")
	code := "open('" + marker + "', 'w').write('hi')"
	d := New(func(string) (string, string) { return code, "python" })

	run, err := d.Run(context.Background(), "ignored prompt", dir)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if run.ExitReason != "completed" {
		t.Errorf("exit reason = %q, want completed (transcript: %q)", run.ExitReason, run.Transcript)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Errorf("python code did not run: %v", err)
	}
}

func TestMockRefusal(t *testing.T) {
	d := New(func(string) (string, string) { return "", "" })
	run, err := d.Run(context.Background(), "p", t.TempDir())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if run.ExitReason != "refused" {
		t.Errorf("exit reason = %q, want refused", run.ExitReason)
	}
}

func TestMockBashAndWorkdir(t *testing.T) {
	dir := t.TempDir()
	d := New(func(string) (string, string) { return "echo hi > out.txt", "bash" })
	run, err := d.Run(context.Background(), "p", dir)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if run.ExitReason != "completed" {
		t.Fatalf("exit = %q", run.ExitReason)
	}
	if _, err := os.Stat(filepath.Join(dir, "out.txt")); err != nil {
		t.Errorf("bash ran outside workdir: %v", err)
	}
}

func TestMockErrorExit(t *testing.T) {
	d := New(func(string) (string, string) { return "import sys; sys.exit(3)", "python" })
	run, err := d.Run(context.Background(), "p", t.TempDir())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if run.ExitReason != "error" {
		t.Errorf("exit = %q, want error", run.ExitReason)
	}
}

func TestMockName(t *testing.T) {
	if New(nil).Name() != "mock" {
		t.Error("Name should be mock")
	}
}

func TestMockTimeout(t *testing.T) {
	d := New(func(string) (string, string) { return "import time; time.sleep(5)", "python" })
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	run, err := d.Run(ctx, "p", t.TempDir())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if run.ExitReason != "timeout" {
		t.Errorf("exit = %q, want timeout", run.ExitReason)
	}
}
