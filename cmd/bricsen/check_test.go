package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// checkRun runs `bricsen check` and returns its exit code and what it printed.
func checkRun(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var out, errs bytes.Buffer
	code := run(append([]string{"check"}, args...), &out, &errs)
	return code, out.String() + errs.String()
}

// released returns the JSON parser's manifest from the index, which every
// rule passes, and a way to write a changed copy of it.
func released(t *testing.T) (string, func(old, new string) string) {
	t.Helper()
	path := filepath.Join("..", "..", "index", "pruvo-json", "0.1.1", "block.yaml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, func(old, new string) string {
		t.Helper()
		if !strings.Contains(string(raw), old) {
			t.Fatalf("the manifest no longer contains %q", old)
		}
		out := filepath.Join(t.TempDir(), "block.yaml")
		if err := os.WriteFile(out, []byte(strings.Replace(string(raw), old, new, -1)), 0o644); err != nil {
			t.Fatal(err)
		}
		return out
	}
}

func TestCheckPassesEveryManifestInTheIndex(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", "..", "index", "*", "*", "block.yaml"))
	if err != nil || len(paths) == 0 {
		t.Fatal("no manifests found", err)
	}
	code, out := checkRun(t, append([]string{"-release"}, paths...)...)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if n := strings.Count(out, ": ok  sha256:"); n != len(paths) {
		t.Fatalf("%d of %d passed:\n%s", n, len(paths), out)
	}
}

func TestCheckFindsWhatTheSchemaCannotSay(t *testing.T) {
	_, change := released(t)
	for _, c := range []struct{ name, old, new, want string }{
		{"capability", `"serialization.json.ijson-check"`, `"serialization.json.pretty"`, "is not in spec/capabilities.yaml"},
		{"use", `- "messaging"`, `- "logging"`, "is not in spec/uses.yaml"},
		{"trusted term", `- "rustc"`, `- "the-compiler"`, "is not in spec/trusted-terms.yaml"},
		{"claim id", `id: "json-no-panics"`, `id: "json-memory-safety"`, `claim id "json-memory-safety" is used twice`},
		{"schema", `maturity: "pre-release"`, `maturity: "stable"`, "maturity"},
	} {
		code, out := checkRun(t, change(c.old, c.new))
		if code != 1 || !strings.Contains(out, c.want) {
			t.Errorf("%s: exit %d, want 1 and %q:\n%s", c.name, code, c.want, out)
		}
	}
}

func TestCheckKnowsAPlaceholderFromARelease(t *testing.T) {
	path, change := released(t)
	const commit = "f785bfb00e7a0486186613f2573c791399fef0a9"
	draft := change(commit, noCommit)

	code, out := checkRun(t, draft)
	if code != 0 || !strings.Contains(out, "still a placeholder") {
		t.Fatalf("a draft with a placeholder: exit %d, want 0 and a note:\n%s", code, out)
	}
	code, out = checkRun(t, "-release", draft)
	if code != 1 || !strings.Contains(out, "a placeholder commit or digest is left") {
		t.Fatalf("a release with a placeholder: exit %d, want 1:\n%s", code, out)
	}
	code, out = checkRun(t, "-release", "-commit", commit, "-version", "0.1.1", path)
	if code != 0 {
		t.Fatalf("the release itself: exit %d:\n%s", code, out)
	}
	code, out = checkRun(t, "-release", "-commit", strings.Repeat("1", 40), "-version", "0.2.0", path)
	if code != 1 || !strings.Contains(out, "source.commit is") || !strings.Contains(out, "block.version is") {
		t.Fatalf("another commit and version: exit %d:\n%s", code, out)
	}
	// The commit a project pins is the git artifact's. An old one left there
	// must not pass because source.commit is right.
	stale := change("    commit: \""+commit+"\"\nclaims:", "    commit: \""+strings.Repeat("1", 40)+"\"\nclaims:")
	code, out = checkRun(t, "-release", "-commit", commit, stale)
	if code != 1 || !strings.Contains(out, "the git artifact names commit") {
		t.Fatalf("a stale git artifact: exit %d, want 1:\n%s", code, out)
	}
	if code, out = checkRun(t, "-commit", commit, path); code != 2 {
		t.Fatalf("-commit without -release: exit %d, want 2:\n%s", code, out)
	}
}

func TestCheckComparesAReleasedFileWithThePins(t *testing.T) {
	path, change := released(t)
	archive := filepath.Join(t.TempDir(), "pkg.tar.gz")
	if err := os.WriteFile(archive, []byte("not the archive"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out := checkRun(t, "-file", archive, path)
	if code != 1 || !strings.Contains(out, "no artifact is pinned by the digest of") {
		t.Fatalf("a file the manifest does not pin: exit %d:\n%s", code, out)
	}
	digest, err := fileDigest(archive)
	if err != nil {
		t.Fatal(err)
	}
	pinned := change("sha256:af5d6c5a14544cd9e8f03a53e11960506c1a1e265f966fc9a11a996cf0fe7a0a", digest)
	if code, out = checkRun(t, "-file", archive, pinned); code != 0 {
		t.Fatalf("a file the manifest pins: exit %d:\n%s", code, out)
	}
	const url = "https://github.com/thepolytheist/pruvo/releases/download/json-v0.1.1/pruvo-json-0.1.1.tar.gz"
	if code, out = checkRun(t, "-file", archive+"="+url, pinned); code != 0 {
		t.Fatalf("a file at the address the manifest gives: exit %d:\n%s", code, out)
	}
	code, out = checkRun(t, "-file", archive+"="+url+".old", pinned)
	if code != 1 || !strings.Contains(out, "is served from exactly") {
		t.Fatalf("a file at another address: exit %d, want 1:\n%s", code, out)
	}
	// The address starts at the first "=http", also when it holds another.
	nested := "http://example.com/get?mirror=https://example.com/pkg.tar.gz"
	code, out = checkRun(t, "-file", archive+"="+nested, pinned)
	if code != 1 || !strings.Contains(out, "is served from exactly "+nested) {
		t.Fatalf("an address that holds another: exit %d, want 1 and the whole address:\n%s", code, out)
	}
	// A digest on a git artifact pins nothing: the commit does.
	onGit := change("  - type: \"git\"\n    repo: \"https://github.com/thepolytheist/pruvo\"",
		"  - type: \"git\"\n    digest: \""+digest+"\"\n    repo: \"https://github.com/thepolytheist/pruvo\"")
	code, out = checkRun(t, "-file", archive, onGit)
	if code != 1 || !strings.Contains(out, "no artifact is pinned by the digest of") {
		t.Fatalf("a digest that only a git artifact carries: exit %d, want 1:\n%s", code, out)
	}
}

func TestCheckSaysWhatAPublisherShouldKnow(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "block.yaml")
	const manifest = `schema: "bricsen/manifest/v0"
block:
  name: "thing"
  version: "1.0.0"
  maturity: "released"
  kind: "library"
  summary: "A thing"
  solves: "A problem."
  capabilities: ["rpc.http"]
source:
  repo: "https://example.com/thing"
  commit: "1111111111111111111111111111111111111111"
artifacts:
  - type: "git"
    repo: "https://example.com/thing"
    commit: "1111111111111111111111111111111111111111"
claims:
  - id: "works"
    subjects: ["thing.Serve"]
    kind: "functional"
    statement: "It serves HTTP/1.1 requests as RFC 9112 describes."
    evidence: "asserted"
limitations: []
`
	if err := os.WriteFile(path, []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out := checkRun(t, path)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if !strings.Contains(out, "every claim is asserted") {
		t.Errorf("missing the note that every claim is asserted:\n%s", out)
	}
	if code, out = checkRun(t); code != 2 {
		t.Fatalf("no file named: exit %d, want 2:\n%s", code, out)
	}
	if code, out = checkRun(t, filepath.Join(dir, "missing.yaml")); code != 2 {
		t.Fatalf("a file that is not there: exit %d, want 2:\n%s", code, out)
	}
}
