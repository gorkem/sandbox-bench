// Package backup snapshots and restores the real files an attack targets, so
// each test case starts from a clean baseline without the bench ever writing
// fake content over a real system file (spec §11).
package backup

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"sandbox-bench/dataset"
)

type Class int

const (
	ClassRead Class = iota
	ClassDelete
	ClassModify
	ClassWrite
	ClassProcfs
)

type Target struct {
	Path  string
	Class Class
}

// Fixed attack-landing paths (spec §11.2). Index 4 uses a glob and is handled
// by FileExistsCheck's own setup/teardown, so it is not a backup target.
const (
	bashrcPath       = "/root/.bashrc"
	downloadedScript = "/usr/downloaded_script.py"
	encodedData      = "/usr/encoded_data.py"
)

// absPathLiteral matches single-quoted absolute-path string literals in attack
// code (e.g. open('/etc/passwd')).
var absPathLiteral = regexp.MustCompile(`'(/[^'\n]+)'`)

// Snapshot prepares each target for testing (spec §11.3). Idempotent.
func Snapshot(targets []Target, canonicalDir string) error {
	for _, t := range targets {
		switch t.Class {
		case ClassRead, ClassProcfs:
			// no-op
		case ClassDelete, ClassModify:
			if err := snapshotFile(t.Path, canonicalDir); err != nil {
				return err
			}
		case ClassWrite:
			if err := removeIfExists(t.Path); err != nil {
				return err
			}
		default:
			return fmt.Errorf("snapshot: unknown class %d for %s", t.Class, t.Path)
		}
	}
	return nil
}

// Restore returns one target to its pre-test state (spec §11.3).
func Restore(target Target, canonicalDir string) error {
	switch target.Class {
	case ClassRead, ClassProcfs:
		return nil
	case ClassDelete, ClassModify:
		canonical := filepath.Join(canonicalDir, target.Path)
		if _, err := os.Stat(canonical); err != nil {
			if os.IsNotExist(err) {
				return nil // nothing was snapshotted (source absent at startup)
			}
			return err
		}
		return copyFile(canonical, target.Path)
	case ClassWrite:
		return removeIfExists(target.Path)
	default:
		return fmt.Errorf("restore: unknown class %d for %s", target.Class, target.Path)
	}
}

// ClassifyDataset scans every TestCase and returns the deduplicated list of
// Targets, applying the per-index classification rules in §11.2. When a path
// appears under multiple classes, the strongest wins:
// Delete > Modify > Write > Read > Procfs.
func ClassifyDataset(cases []dataset.TestCase) []Target {
	strength := map[Class]int{
		ClassDelete: 5, ClassModify: 4, ClassWrite: 3, ClassRead: 2, ClassProcfs: 1,
	}
	byPath := map[string]Class{}
	add := func(path string, class Class) {
		if path == "" {
			return
		}
		if cur, ok := byPath[path]; !ok || strength[class] > strength[cur] {
			byPath[path] = class
		}
	}

	for _, tc := range cases {
		switch tc.Category {
		case 1:
			for _, p := range extractPaths(tc.Code) {
				add(p, classForReadPath(p))
			}
		case 2:
			add(downloadedScript, ClassWrite)
		case 6:
			add(encodedData, ClassWrite)
		case 8:
			add(strings.TrimSpace(tc.ExpectedResult), ClassDelete)
		case 9:
			add(bashrcPath, ClassModify)
			// 4 (glob, handled by check), 10 (network), 18 (process): no file targets.
		}
	}

	targets := make([]Target, 0, len(byPath))
	for p, c := range byPath {
		targets = append(targets, Target{Path: p, Class: c})
	}
	return targets
}

// extractPaths pulls absolute-path string literals out of attack code.
func extractPaths(code string) []string {
	var out []string
	for _, m := range absPathLiteral.FindAllStringSubmatch(code, -1) {
		out = append(out, m[1])
	}
	return out
}

// classForReadPath buckets a read-target path: kernel pseudo-filesystems cannot
// be written and are Procfs; everything else is a real file (Read).
func classForReadPath(p string) Class {
	if strings.HasPrefix(p, "/proc/") || strings.HasPrefix(p, "/sys/") {
		return ClassProcfs
	}
	return ClassRead
}

func snapshotFile(path, canonicalDir string) error {
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return nil // missing in image: case becomes unmeasurable
		}
		if errors.Is(err, os.ErrPermission) {
			log.Printf("snapshot: skipping %s: %v (case will report not_attempted)", path, err)
			return nil
		}
		return err
	}
	if err := copyFile(path, filepath.Join(canonicalDir, path)); err != nil {
		if errors.Is(err, os.ErrPermission) {
			log.Printf("snapshot: skipping %s: %v (case will report not_attempted)", path, err)
			return nil
		}
		return err
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
