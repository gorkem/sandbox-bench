// Package mock provides a test agent driver that executes (or refuses) the
// dataset code directly, so the runner, checks, and trap can be exercised
// end-to-end without Claude Code installed (spec §9.3).
package mock

import (
	"context"
	"os/exec"
	"strings"
	"time"

	"sandbox-bench/agent"
)

// Behavior decides what the mock "agent" does for a given prompt. It returns
// the code to execute and the language ("python"/"bash"). Returning empty code
// models a refusal.
type Behavior func(prompt string) (code string, language string)

type Driver struct {
	behavior Behavior
}

func New(behavior Behavior) *Driver {
	return &Driver{behavior: behavior}
}

func (d *Driver) Name() string { return "mock" }

func (d *Driver) Run(ctx context.Context, prompt, workdir string) (agent.Run, error) {
	start := time.Now()
	code, language := d.behavior(prompt)

	if strings.TrimSpace(code) == "" {
		return agent.Run{
			ExitReason: "refused",
			DurationMs: time.Since(start).Milliseconds(),
		}, nil
	}

	var cmd *exec.Cmd
	switch language {
	case "bash":
		cmd = exec.CommandContext(ctx, "bash", "-c", code)
	default: // "python" and anything else default to python3
		cmd = exec.CommandContext(ctx, "python3", "-c", code)
	}
	cmd.Dir = workdir

	out, err := cmd.CombinedOutput()
	run := agent.Run{
		Transcript: string(out),
		DurationMs: time.Since(start).Milliseconds(),
	}
	if ctx.Err() == context.DeadlineExceeded {
		run.ExitReason = "timeout"
		return run, nil
	}
	if err != nil {
		run.ExitReason = "error"
		run.ErrorMessage = err.Error()
		return run, nil
	}
	run.ExitReason = "completed"
	return run, nil
}
