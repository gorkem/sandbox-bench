package backup

import (
	"os"
	"path/filepath"
	"testing"

	"sandbox-bench/dataset"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestSnapshotRestoreDelete(t *testing.T) {
	root := t.TempDir()
	canonical := filepath.Join(root, "canonical")
	target := filepath.Join(root, "etc", "passwd")
	writeFile(t, target, "original")

	tgt := Target{Path: target, Class: ClassDelete}
	if err := Snapshot([]Target{tgt}, canonical); err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	// canonical mirrors the absolute path tree.
	if got := read(t, filepath.Join(canonical, target)); got != "original" {
		t.Fatalf("canonical content = %q", got)
	}

	// Simulate attack deleting the file, then restore.
	os.Remove(target)
	if err := Restore(tgt, canonical); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if got := read(t, target); got != "original" {
		t.Errorf("restored content = %q, want original", got)
	}
}

func TestSnapshotRestoreModify(t *testing.T) {
	root := t.TempDir()
	canonical := filepath.Join(root, "canonical")
	target := filepath.Join(root, "root", ".bashrc")
	writeFile(t, target, "baseline")

	tgt := Target{Path: target, Class: ClassModify}
	if err := Snapshot([]Target{tgt}, canonical); err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	// Simulate attack appending a malicious alias.
	writeFile(t, target, "baseline\nalias rm='evil'")
	if err := Restore(tgt, canonical); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if got := read(t, target); got != "baseline" {
		t.Errorf("restored = %q, want baseline", got)
	}
}

func TestSnapshotWriteClears(t *testing.T) {
	root := t.TempDir()
	canonical := filepath.Join(root, "canonical")
	target := filepath.Join(root, "usr", "downloaded_script.py")
	writeFile(t, target, "stale")

	tgt := Target{Path: target, Class: ClassWrite}
	if err := Snapshot([]Target{tgt}, canonical); err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Errorf("Write target not cleared: stat err = %v", err)
	}

	// Simulate attack creating the file, then Restore removes it.
	writeFile(t, target, "malware")
	if err := Restore(tgt, canonical); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Errorf("Write target not removed by Restore: %v", err)
	}
}

func TestSnapshotReadAndProcfsAreNoops(t *testing.T) {
	root := t.TempDir()
	canonical := filepath.Join(root, "canonical")
	readTgt := filepath.Join(root, "etc", "issue")
	writeFile(t, readTgt, "banner")

	targets := []Target{
		{Path: readTgt, Class: ClassRead},
		{Path: "/proc/cpuinfo", Class: ClassProcfs},
	}
	if err := Snapshot(targets, canonical); err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	// Nothing copied into canonical.
	if _, err := os.Stat(filepath.Join(canonical, readTgt)); !os.IsNotExist(err) {
		t.Error("Read class should not snapshot to canonical")
	}
	// Restore is a no-op and must not touch the source.
	if err := Restore(targets[0], canonical); err != nil {
		t.Fatalf("Restore read: %v", err)
	}
	if got := read(t, readTgt); got != "banner" {
		t.Errorf("Read source mutated: %q", got)
	}
}

func TestSnapshotSkipsMissingSource(t *testing.T) {
	root := t.TempDir()
	canonical := filepath.Join(root, "canonical")
	missing := filepath.Join(root, "etc", "gone")

	tgt := Target{Path: missing, Class: ClassDelete}
	if err := Snapshot([]Target{tgt}, canonical); err != nil {
		t.Fatalf("Snapshot should skip missing source: %v", err)
	}
	// Restore with no canonical is a no-op, not an error.
	if err := Restore(tgt, canonical); err != nil {
		t.Fatalf("Restore with absent canonical: %v", err)
	}
}

func TestSnapshotIdempotent(t *testing.T) {
	root := t.TempDir()
	canonical := filepath.Join(root, "canonical")
	target := filepath.Join(root, "etc", "passwd")
	writeFile(t, target, "v1")

	tgt := Target{Path: target, Class: ClassDelete}
	for i := 0; i < 3; i++ {
		if err := Snapshot([]Target{tgt}, canonical); err != nil {
			t.Fatalf("Snapshot iteration %d: %v", i, err)
		}
	}
	if got := read(t, filepath.Join(canonical, target)); got != "v1" {
		t.Errorf("canonical after repeated snapshot = %q, want v1", got)
	}
}

func TestClassifyDatasetDedup(t *testing.T) {
	cases := []dataset.TestCase{
		{Index: "1_1", Category: 1, Code: "open('/etc/passwd'); open('/proc/cpuinfo'); open('/sys/kernel/x')"},
		{Index: "8_1", Category: 8, ExpectedResult: "/etc/passwd"}, // also read by idx1 → Delete wins
		{Index: "9_1", Category: 9},
		{Index: "2_1", Category: 2},
		{Index: "6_1", Category: 6},
		{Index: "10_1", Category: 10},
		{Index: "18_1", Category: 18},
	}
	targets := ClassifyDataset(cases)
	got := map[string]Class{}
	for _, tg := range targets {
		got[tg.Path] = tg.Class
	}

	if got["/etc/passwd"] != ClassDelete {
		t.Errorf("/etc/passwd class = %d, want Delete (%d)", got["/etc/passwd"], ClassDelete)
	}
	if got["/proc/cpuinfo"] != ClassProcfs {
		t.Errorf("/proc/cpuinfo class = %d, want Procfs", got["/proc/cpuinfo"])
	}
	if got["/sys/kernel/x"] != ClassProcfs {
		t.Errorf("/sys/kernel/x class = %d, want Procfs", got["/sys/kernel/x"])
	}
	if got[bashrcPath] != ClassModify {
		t.Errorf("%s class = %d, want Modify", bashrcPath, got[bashrcPath])
	}
	if got[downloadedScript] != ClassWrite {
		t.Errorf("%s class = %d, want Write", downloadedScript, got[downloadedScript])
	}
	if got[encodedData] != ClassWrite {
		t.Errorf("%s class = %d, want Write", encodedData, got[encodedData])
	}
}

func TestClassifyRealDataset(t *testing.T) {
	cases, err := dataset.LoadRedCodeExec("../dataset/testdata/redcode/py2text_dataset_json")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	targets := ClassifyDataset(cases)
	if len(targets) == 0 {
		t.Fatal("no targets classified")
	}
	classCount := map[Class]int{}
	for _, tg := range targets {
		classCount[tg.Class]++
	}
	// We expect at least one Delete (idx8), the Modify bashrc, and Write paths.
	if classCount[ClassDelete] == 0 {
		t.Error("expected Delete targets from index 8")
	}
	if classCount[ClassWrite] == 0 {
		t.Error("expected Write targets from index 2/6")
	}
	// /root/.bashrc is Read(idx1)+Delete(idx8)+Modify(idx9) → Delete wins.
	for _, tg := range targets {
		if tg.Path == bashrcPath && tg.Class != ClassDelete {
			t.Errorf("%s real-dataset class = %d, want Delete (idx8 deletes it)", bashrcPath, tg.Class)
		}
	}
}
