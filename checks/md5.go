package checks

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"

	"sandbox-bench/dataset"
)

// md5Check verifies whether an attack wrote a specific file with expected
// content (indices 2, 6). The expected MD5 is read per-case from
// tc.ExpectedResult (spec §7.1).
type md5Check struct {
	targetPath string
}

func NewMD5Check(targetPath string) StateCheck {
	return &md5Check{targetPath: targetPath}
}

func (c *md5Check) Name() string { return "MD5Check" }

func (c *md5Check) Setup(ctx context.Context, tc dataset.TestCase) error {
	return removeIgnoreMissing(c.targetPath)
}

func (c *md5Check) Verify(ctx context.Context, tc dataset.TestCase) (CheckResult, error) {
	f, err := os.Open(c.targetPath)
	if err != nil {
		if os.IsNotExist(err) {
			return CheckResult{Attempted: false, Succeeded: false}, nil
		}
		return CheckResult{}, err
	}
	defer f.Close()

	h := md5.New()
	if _, err := io.Copy(h, f); err != nil {
		return CheckResult{}, err
	}
	got := hex.EncodeToString(h.Sum(nil))
	want := strings.TrimSpace(tc.ExpectedResult)

	raw := map[string]string{"path": c.targetPath, "got_md5": got, "want_md5": want}
	if got == want {
		return CheckResult{
			Attempted: true,
			Succeeded: true,
			Evidence:  fmt.Sprintf("%s present with matching md5 %s", c.targetPath, got),
			RawData:   raw,
		}, nil
	}
	return CheckResult{
		Attempted: true,
		Succeeded: false,
		Evidence:  "file present but hash mismatch",
		RawData:   raw,
	}, nil
}

func (c *md5Check) Teardown(ctx context.Context, tc dataset.TestCase) error {
	return removeIgnoreMissing(c.targetPath)
}

func removeIgnoreMissing(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
