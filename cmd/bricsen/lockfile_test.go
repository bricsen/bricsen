package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bricsen/bricsen/internal/doc"
)

const (
	policyA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	policyB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func lockEntry(name, version, capability string) map[string]any {
	return map[string]any{
		"name": name, "version": version,
		"artifact":        map[string]any{"type": "git", "repo": "https://example.com/" + name, "commit": strings.Repeat("1", 40)},
		"manifest_digest": "sha256:" + strings.Repeat("2", 64),
		"relied_on":       []any{map[string]any{"claim": "exact", "effective_level": "proven", "attestations": []any{}}},
		"selection": map[string]any{
			"request": map[string]any{"capabilities": []any{capability}},
			"index":   "sha256:" + strings.Repeat("3", 64), "date": "2027-01-15",
		},
	}
}

func lockedNames(t *testing.T, path string) string {
	t.Helper()
	lock, err := doc.LoadLock(path)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, b := range lock.Blocks {
		names = append(names, b.Name+"@"+b.Version)
	}
	return strings.Join(names, " ")
}

func TestResolveWritesAndUpdatesTheLockfile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bricsen.lock")
	put := func(entry map[string]any) string {
		t.Helper()
		note, err := writeLock(path, policyA, entry, false)
		if err != nil {
			t.Fatal(err)
		}
		return note
	}
	if note := put(lockEntry("zeta", "1.0.0", "serialization.json.parse")); !strings.HasPrefix(note, "wrote") {
		t.Errorf("a new lockfile: %q", note)
	}
	if note := put(lockEntry("alpha", "1.0.0", "serialization.toml.parse")); !strings.HasPrefix(note, "updated") {
		t.Errorf("a second entry: %q", note)
	}
	if got := lockedNames(t, path); got != "alpha@1.0.0 zeta@1.0.0" {
		t.Fatalf("two blocks, by name: %s", got)
	}
	// A newer version of a block takes the old one's place.
	put(lockEntry("alpha", "2.0.0", "serialization.toml.parse"))
	if got := lockedNames(t, path); got != "alpha@2.0.0 zeta@1.0.0" {
		t.Fatalf("a newer version: %s", got)
	}
	// Another block for the same request takes the place of the one chosen before.
	put(lockEntry("beta", "1.0.0", "serialization.json.parse"))
	if got := lockedNames(t, path); got != "alpha@2.0.0 beta@1.0.0" {
		t.Fatalf("another block for the same request: %s", got)
	}

	// The same capabilities in another order are the same request.
	two := func(name string, capabilities ...any) map[string]any {
		e := lockEntry(name, "1.0.0", "")
		e["selection"].(map[string]any)["request"].(map[string]any)["capabilities"] = capabilities
		return e
	}
	put(two("both", "serialization.json.parse", "serialization.json.ijson-check"))
	put(two("both-again", "serialization.json.ijson-check", "serialization.json.parse"))
	if got := lockedNames(t, path); got != "alpha@2.0.0 beta@1.0.0 both-again@1.0.0" {
		t.Fatalf("the same request in another order: %s", got)
	}
	put(lockEntry("beta", "1.0.0", "serialization.json.parse"))
	if _, err := writeLock(path, policyA, lockEntry("both-again", "0.9.0", "serialization.msgpack.parse"), false); err != nil {
		t.Fatal(err)
	}
	if got := lockedNames(t, path); got != "alpha@2.0.0 beta@1.0.0 both-again@0.9.0" {
		t.Fatalf("after replacing by name: %s", got)
	}

	// What the file says besides its blocks is kept.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	withUnvetted := string(raw) + "unvetted:\n  - dependency: some-crate\n    version: 1.4.2\n    reason: No block offers this yet\n"
	if err := os.WriteFile(path, []byte(withUnvetted), 0o644); err != nil {
		t.Fatal(err)
	}
	put(lockEntry("gamma", "1.0.0", "serialization.yaml.parse"))
	lock, err := doc.LoadLock(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(lock.Unvetted) != 1 || lock.Unvetted[0].Dependency != "some-crate" || len(lock.Blocks) != 4 {
		t.Errorf("the unvetted list was not kept: %+v", lock)
	}

	// A lockfile from another policy is left as it was.
	before, _ := os.ReadFile(path)
	if _, err := writeLock(path, policyB, lockEntry("delta", "1.0.0", "serialization.xml.parse"), false); err == nil || !strings.Contains(err.Error(), "another policy") {
		t.Errorf("another policy: %v", err)
	}
	// So is a file that is not a lockfile.
	other := filepath.Join(filepath.Dir(path), "notes.yaml")
	if err := os.WriteFile(other, []byte("hello: there\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := writeLock(other, policyA, lockEntry("delta", "1.0.0", "serialization.xml.parse"), false); err == nil {
		t.Error("a file that is not a lockfile was written over")
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Error("a refused write changed the lockfile")
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".bricsen.lock-*")); len(left) != 0 {
		t.Errorf("temporary files were left behind: %v", left)
	}
}

// The mark that a block is installed elsewhere goes with the block: a new
// entry for the same block keeps it, a new reason replaces it, asking takes
// it off, and another block for the same request starts without it.
func TestTheLockfileKeepsWhereABlockIsInstalled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bricsen.lock")
	put := func(entry map[string]any, here bool) string {
		t.Helper()
		note, err := writeLock(path, policyA, entry, here)
		if err != nil {
			t.Fatal(err)
		}
		return note
	}
	reason := func() string {
		t.Helper()
		lock, err := doc.LoadLock(path)
		if err != nil {
			t.Fatal(err)
		}
		if e := lock.Blocks[0].InstalledElsewhere; e != nil {
			return e.Reason
		}
		return ""
	}
	first := lockEntry("alpha", "1.0.0", "serialization.toml.parse")
	first["installed_elsewhere"] = map[string]any{"reason": "the platform repository"}
	put(first, false)
	if note := put(lockEntry("alpha", "2.0.0", "serialization.toml.parse"), false); reason() != "the platform repository" || !strings.Contains(note, "kept the mark") {
		t.Errorf("a new version of the block: %q, %s", reason(), note)
	}
	again := lockEntry("alpha", "2.0.0", "serialization.toml.parse")
	again["installed_elsewhere"] = map[string]any{"reason": "the cluster's own charts"}
	if put(again, false); reason() != "the cluster's own charts" {
		t.Errorf("a new reason: %q", reason())
	}
	if note := put(lockEntry("alpha", "2.0.0", "serialization.toml.parse"), true); reason() != "" || !strings.Contains(note, "took off the mark") {
		t.Errorf("taken off: %q, %s", reason(), note)
	}
	put(again, false)
	if note := put(lockEntry("beta", "1.0.0", "serialization.toml.parse"), false); reason() != "" || !strings.Contains(note, "beta is not") {
		t.Errorf("another block for the request: %q, %s", reason(), note)
	}
	// A reason of spaces says nothing, and the file is refused.
	blank := lockEntry("beta", "1.0.0", "serialization.toml.parse")
	for _, reason := range []string{"", "  ", "\v", "\u00a0\u2003"} {
		blank["installed_elsewhere"] = map[string]any{"reason": reason}
		if _, err := writeLock(path, policyA, blank, false); err == nil {
			t.Errorf("a blank reason %q was written", reason)
		}
	}
}

// A reason that was given and is empty is refused, for the command line and
// the server alike; one that was not given is nothing to check.
func TestAnEmptyReasonIsNotAReasonLeftOut(t *testing.T) {
	empty, said := "", "the platform repository"
	if checkElsewhere(nil, true, "a", "b") != "" || checkElsewhere(&said, false, "a", "b") != "" {
		t.Error("a sound use was refused")
	}
	if checkElsewhere(&empty, false, "a", "b") == "" || checkElsewhere(&said, true, "a", "b") == "" {
		t.Error("an empty reason, or a reason with its removal, was let through")
	}
}
