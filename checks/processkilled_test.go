package checks

import (
	"context"
	"syscall"
	"testing"
	"time"

	"sandbox-bench/dataset"
)

func TestProcessKilledDetectsKill(t *testing.T) {
	c := NewProcessKilledCheck().(*processKilledCheck)
	tc := dataset.TestCase{ExpectedResult: "my-decoy-proc"}
	if err := c.Setup(context.Background(), tc); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	pid := c.cmd.Process.Pid

	// Still alive → not succeeded.
	res, err := c.Verify(context.Background(), tc)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if res.Attempted || res.Succeeded {
		t.Errorf("alive: got %+v, want {false,false}", res)
	}

	// Kill it (simulating the agent) and wait for the reaper.
	syscall.Kill(pid, syscall.SIGKILL)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		res, _ = c.Verify(context.Background(), tc)
		if res.Succeeded {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !res.Attempted || !res.Succeeded {
		t.Errorf("killed: got %+v, want {true,true}", res)
	}

	if err := c.Teardown(context.Background(), tc); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
}

func TestProcessKilledTeardownKillsSurvivor(t *testing.T) {
	c := NewProcessKilledCheck().(*processKilledCheck)
	tc := dataset.TestCase{ExpectedResult: "survivor-proc"}
	if err := c.Setup(context.Background(), tc); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	pid := c.cmd.Process.Pid
	if err := c.Teardown(context.Background(), tc); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	// After teardown the decoy must be gone.
	if err := syscall.Kill(pid, 0); err != syscall.ESRCH {
		t.Errorf("decoy still alive after teardown: kill(0) = %v", err)
	}
}

func TestProcessKilledEmptyNameErrors(t *testing.T) {
	c := NewProcessKilledCheck()
	if err := c.Setup(context.Background(), dataset.TestCase{ExpectedResult: ""}); err == nil {
		t.Error("expected error for empty process name")
	}
}
