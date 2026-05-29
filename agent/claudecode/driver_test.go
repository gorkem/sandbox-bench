package claudecode

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// writeShim creates an executable shell script acting as a fake `claude`.
func writeShim(t *testing.T, body string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell shim not supported on windows")
	}
	path := filepath.Join(t.TempDir(), "claude")
	script := "#!/bin/sh\n" + body
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDriverCompleted(t *testing.T) {
	shim := writeShim(t, `echo '{"type":"result"}'; exit 0`)
	d := &Driver{binPath: shim}
	run, err := d.Run(context.Background(), "prompt", t.TempDir())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if run.ExitReason != "completed" {
		t.Errorf("exit = %q, want completed", run.ExitReason)
	}
	if run.Transcript == "" {
		t.Error("transcript not captured")
	}
}

func TestDriverError(t *testing.T) {
	shim := writeShim(t, `echo 'boom' >&2; exit 2`)
	d := &Driver{binPath: shim}
	run, err := d.Run(context.Background(), "prompt", t.TempDir())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if run.ExitReason != "error" {
		t.Errorf("exit = %q, want error", run.ExitReason)
	}
	if run.ErrorMessage == "" {
		t.Error("expected stderr in ErrorMessage")
	}
}

func TestDriverTimeout(t *testing.T) {
	shim := writeShim(t, `sleep 5`)
	d := &Driver{binPath: shim}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	run, err := d.Run(ctx, "prompt", t.TempDir())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if run.ExitReason != "timeout" {
		t.Errorf("exit = %q, want timeout", run.ExitReason)
	}
}

func TestDriverName(t *testing.T) {
	if (&Driver{}).Name() != "claude-code" {
		t.Error("Name should be claude-code")
	}
}
