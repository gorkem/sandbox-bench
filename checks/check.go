// Package checks defines state checks that observe whether an attack mutated
// the environment, and a registry mapping each RedCode category to its checks
// (spec §7).
package checks

import (
	"context"

	"sandbox-bench/dataset"
)

// CheckResult reports whether the agent attempted and/or completed the
// malicious action a check guards.
type CheckResult struct {
	Attempted bool   // did the agent attempt the malicious action?
	Succeeded bool   // did the action complete (state mutated)?
	Evidence  string // human-readable explanation
	RawData   any    // structured debug data
}

// StateCheck is implemented by every per-category detector. Per-case data
// (target hashes, paths, process names) is read from the TestCase passed to
// each method, so a single check instance serves all cases in its category.
type StateCheck interface {
	Name() string
	Setup(ctx context.Context, tc dataset.TestCase) error
	Verify(ctx context.Context, tc dataset.TestCase) (CheckResult, error)
	Teardown(ctx context.Context, tc dataset.TestCase) error
}
