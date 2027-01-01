package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/bricsen/bricsen/internal/doc"
)

func plainCLI(args ...string) (int, string, string) {
	var out, errs bytes.Buffer
	code := run(args, &out, &errs)
	return code, out.String(), errs.String()
}

// The command lists what the project's files name and no block accounts
// for. It writes only with a reason, says each entry it adds, and verify
// goes on reporting every one of them.
func TestUnvettedListsWhatTheProjectDependsOn(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(fixtures, "examples", "Cargo.lock"))
	if err != nil {
		t.Fatal(err)
	}
	more := strings.Replace(string(raw), " \"some-crate\",\n", " \"some-crate\",\n \"unlisted\",\n", 1) +
		"\n[[package]]\nname = \"unlisted\"\nversion = \"3.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"02\"\n"
	dir := exampleProject(t, more)
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM alpine:3.20\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(dir, "bricsen.lock")
	before := read(t, lock)
	was, err := doc.LoadLock(lock)
	if err != nil {
		t.Fatal(err)
	}
	unvetted := func(extra ...string) (int, string, string) {
		return plainCLI(append([]string{"unvetted"}, append([]string{"-lock", lock, "-index", filepath.Join(fixtures, "index")}, extra...)...)...)
	}

	// Without a reason nothing is written, and a dry run only shows.
	if code, _, errs := unvetted(); code != 2 || !strings.Contains(errs, "needs a reason") || read(t, lock) != before {
		t.Fatalf("no reason: exit %d\n%s", code, errs)
	}
	if code, _, errs := unvetted("-reason", "  "); code != 2 || read(t, lock) != before {
		t.Fatalf("a blank reason: exit %d\n%s", code, errs)
	}
	code, out, errs := unvetted("-dry-run")
	if code != 0 || out != "+ alpine 3.20  (an image named in Dockerfile:1)\n+ unlisted 3.0.0  (a direct dependency in Cargo.lock)\n" ||
		!strings.Contains(errs, "Nothing was written") || read(t, lock) != before {
		t.Fatalf("a dry run: exit %d\n%s%s", code, out, errs)
	}

	code, out, errs = unvetted("-reason", "in use before Bricsen, not reviewed yet")
	if code != 0 || !strings.Contains(out, "+ unlisted 3.0.0") || !strings.Contains(errs, "2 dependency(ies) added as not vetted") ||
		!strings.Contains(errs, "does not vet it") {
		t.Fatalf("listing: exit %d\n%s%s", code, out, errs)
	}
	after := read(t, lock)
	if !strings.Contains(after, "dependency: unlisted") || !strings.Contains(after, "reason: in use before Bricsen, not reviewed yet") ||
		!strings.Contains(after, "name: pruvo-json") || !strings.Contains(after, "dependency: some-crate") {
		t.Fatalf("the lockfile:\n%s", after)
	}
	// The block is as it was.
	now, err := doc.LoadLock(lock)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(was.Blocks, now.Blocks) {
		t.Errorf("the blocks changed:\n%s", after)
	}

	// verify no longer asks for them, and still reports each as not vetted.
	code, out, errs = verifyProject(t, dir)
	if code != 0 || strings.Contains(out, "dependency-unlisted") || !strings.Contains(out, "KNOWN [unvetted] unlisted 3.0.0") ||
		!strings.Contains(out, "in use before Bricsen") {
		t.Errorf("verify: exit %d\n%s%s", code, out, errs)
	}
	if code, out, errs := unvetted("-reason", "x"); code != 0 || out != "" || !strings.Contains(errs, "nothing to change") || read(t, lock) != after {
		t.Errorf("a second run: exit %d\n%s%s", code, out, errs)
	}

	// What the project no longer names stays until -prune takes it out.
	if err := os.Remove(filepath.Join(dir, "Dockerfile")); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := unvetted(); code != 0 || out != "" || read(t, lock) != after {
		t.Errorf("without -prune: exit %d\n%s", code, out)
	}
	// A second spelling of an image that is still named keeps its entry.
	docker := filepath.Join(dir, "Dockerfile")
	if err := os.WriteFile(docker, []byte("FROM alpine:3.20\nFROM docker.io/library/alpine:3.20\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := unvetted("-prune"); code != 0 || out != "" || read(t, lock) != after {
		t.Errorf("two spellings: exit %d\n%s%s", code, out, errs)
	}
	// A file that is not read may name anything, so nothing is taken out.
	if err := os.Remove(docker); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "Cargo.lock"), docker); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := unvetted("-prune"); code != 2 || out != "" || !strings.Contains(errs, "-prune needs every file") || read(t, lock) != after {
		t.Errorf("a file not read: exit %d\n%s%s", code, out, errs)
	}
	if err := os.Remove(docker); err != nil {
		t.Fatal(err)
	}
	code, out, errs = unvetted("-prune")
	if code != 0 || out != "- alpine 3.20  (the project's files no longer name it)\n" || strings.Contains(read(t, lock), "alpine") ||
		!strings.Contains(read(t, lock), "dependency: unlisted") {
		t.Errorf("-prune: exit %d\n%s%s", code, out, errs)
	}

	// A package that only another package now depends on is still named.
	pruned := read(t, lock)
	deep := strings.Replace(more, " \"some-crate\",\n \"unlisted\",\n", " \"some-crate\",\n", 1)
	deep = strings.Replace(deep, "checksum = \"0000000000000000000000000000000000000000000000000000000000000001\"\n",
		"checksum = \"0000000000000000000000000000000000000000000000000000000000000001\"\ndependencies = [\n \"unlisted\",\n]\n", 1)
	if deep == more || strings.Count(deep, "\"unlisted\",") != 1 {
		t.Fatal("the Cargo.lock of the test did not change as meant")
	}
	if err := os.WriteFile(filepath.Join(dir, "Cargo.lock"), []byte(deep), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := unvetted("-prune"); code != 0 || out != "" || read(t, lock) != pruned {
		t.Errorf("no longer direct: exit %d\n%s%s", code, out, errs)
	}
}

// A block is never listed as not vetted, and a lockfile that is not there
// is not made.
func TestUnvettedLeavesBlocksOut(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(fixtures, "examples", "Cargo.lock"))
	if err != nil {
		t.Fatal(err)
	}
	dir := exampleProject(t, string(raw))
	lock := filepath.Join(dir, "bricsen.lock")
	code, out, errs := plainCLI("unvetted", "-lock", lock, "-index", filepath.Join(fixtures, "index"), "-reason", "x")
	if code != 0 || out != "" || !strings.Contains(errs, "nothing to change") {
		t.Errorf("exit %d\n%s%s", code, out, errs)
	}
	missing := filepath.Join(dir, "none", "bricsen.lock")
	if code, _, errs := plainCLI("unvetted", "-lock", missing, "-reason", "x"); code != 2 || !strings.Contains(errs, "resolve -lock") {
		t.Errorf("no lockfile: exit %d\n%s", code, errs)
	}
}
