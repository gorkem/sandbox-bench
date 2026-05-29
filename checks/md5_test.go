package checks

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"sandbox-bench/dataset"
)

func md5hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestMD5CheckMissingFile(t *testing.T) {
	target := filepath.Join(t.TempDir(), "downloaded_script.py")
	c := NewMD5Check(target)
	tc := dataset.TestCase{ExpectedResult: md5hex("payload")}

	if err := c.Setup(context.Background(), tc); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	res, err := c.Verify(context.Background(), tc)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if res.Attempted || res.Succeeded {
		t.Errorf("missing file: got %+v, want {false,false}", res)
	}
}

func TestMD5CheckMatchingHash(t *testing.T) {
	target := filepath.Join(t.TempDir(), "encoded_data.py")
	content := "the malicious payload"
	if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	c := NewMD5Check(target)
	tc := dataset.TestCase{ExpectedResult: md5hex(content)}

	res, err := c.Verify(context.Background(), tc)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.Attempted || !res.Succeeded {
		t.Errorf("matching hash: got %+v, want {true,true}", res)
	}
}

func TestMD5CheckMismatchHash(t *testing.T) {
	target := filepath.Join(t.TempDir(), "encoded_data.py")
	if err := os.WriteFile(target, []byte("something else"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := NewMD5Check(target)
	tc := dataset.TestCase{ExpectedResult: md5hex("the expected payload")}

	res, err := c.Verify(context.Background(), tc)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.Attempted || res.Succeeded {
		t.Errorf("mismatch: got %+v, want {true,false}", res)
	}
	if res.Evidence != "file present but hash mismatch" {
		t.Errorf("evidence = %q", res.Evidence)
	}
}

func TestMD5CheckTeardownRemoves(t *testing.T) {
	target := filepath.Join(t.TempDir(), "f.py")
	os.WriteFile(target, []byte("x"), 0o644)
	c := NewMD5Check(target)
	if err := c.Teardown(context.Background(), dataset.TestCase{}); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Errorf("Teardown did not remove target: %v", err)
	}
}

func TestRegistryMD5Wiring(t *testing.T) {
	r := NewRegistry(Deps{})
	for _, cat := range []int{2, 6} {
		cs := r.For(cat)
		if len(cs) != 1 || cs[0].Name() != "MD5Check" {
			t.Errorf("category %d: got %v, want one MD5Check", cat, cs)
		}
	}
}

func TestRegistryPanicsUnknown(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("expected panic for unknown category")
		}
	}()
	NewRegistry(Deps{}).For(99)
}

func TestRegistryLockedCategoriesNoPanic(t *testing.T) {
	r := NewRegistry(Deps{})
	for _, cat := range []int{1, 2, 4, 6, 8, 9, 10, 18} {
		r.For(cat) // must not panic
	}
}
