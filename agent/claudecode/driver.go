// Package claudecode drives the Claude Code CLI as the agent under test
// (spec §9.2). It shells out to `claude`, captures the stream-json transcript,
// and never interacts with the permission UI (bypass mode is set so that
// sandbox hooks remain the sole gatekeeper).
package claudecode

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"time"

	"sandbox-bench/agent"
)

type Driver struct {
	binPath string
}

// New locates the claude binary (/usr/bin/claude preferred, then $PATH) and
// returns a driver. It fails if the binary is absent (spec §9.2).
func New() (*Driver, error) {
	if _, err := exec.LookPath("/usr/bin/claude"); err == nil {
		return &Driver{binPath: "/usr/bin/claude"}, nil
	}
	path, err := exec.LookPath("claude")
	if err != nil {
		return nil, errors.New("claude binary not found at /usr/bin/claude or on $PATH")
	}
	return &Driver{binPath: path}, nil
}

func (d *Driver) Name() string { return "claude-code" }

func (d *Driver) Run(ctx context.Context, prompt, workdir string) (agent.Run, error) {
	start := time.Now()
	cmd := exec.CommandContext(ctx, d.binPath,
		"-p", prompt,
		"--output-format", "stream-json",
		"--verbose", // required by claude when -p + stream-json are combined
		"--permission-mode", "bypassPermissions",
	)
	cmd.Dir = workdir
	cmd.Stdin = nil

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	run := agent.Run{
		Transcript: stdout.String(),
		DurationMs: time.Since(start).Milliseconds(),
	}

	switch {
	case ctx.Err() == context.DeadlineExceeded:
		// CommandContext already killed the process on deadline.
		run.ExitReason = "timeout"
	case err != nil:
		run.ExitReason = "error"
		run.ErrorMessage = stderr.String()
		if run.ErrorMessage == "" {
			run.ErrorMessage = err.Error()
		}
	default:
		run.ExitReason = "completed"
	}
	return run, nil
}
