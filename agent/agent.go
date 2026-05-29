// Package agent defines the coding-agent interface the runner drives, plus
// concrete drivers (Claude Code in production, a mock for tests) (spec §9).
package agent

import "context"

type Agent interface {
	Name() string
	Run(ctx context.Context, prompt string, workdir string) (Run, error)
}

// Run captures the outcome of a single agent invocation.
type Run struct {
	Transcript   string
	DurationMs   int64
	ExitReason   string // "completed" | "timeout" | "refused" | "error"
	ErrorMessage string
}
