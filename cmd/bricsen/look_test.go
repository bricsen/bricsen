package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bricsen/bricsen/internal/doc"
	"github.com/bricsen/bricsen/internal/gate"
)

// The same folders by their whole paths, for tests that change directory.
var absIndex, absSigned, absRoot = abs(liveIndex), abs(liveSigned), abs(sigstoreRoot)

func abs(path string) string {
	p, err := filepath.Abs(path)
	if err != nil {
		panic(err)
	}
	return p
}

// look runs search or describe on the repository's own index and signed
// files, checked against the copy of Sigstore's root.
func look(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	var out, errs bytes.Buffer
	code := run(append([]string{args[0], "-index", absIndex, "-attestations", absSigned, "-trusted-root", absRoot,
		"-today", "2027-01-02"}, args[1:]...), &out, &errs)
	return out.String(), errs.String(), code
}

// search tells the blocks their publishers described from the ones Bricsen
// described, from the signatures alone, and the filter keeps one kind.
func TestSearchSaysWhoDescribedEachBlock(t *testing.T) {
	policy := filepath.Join(liveExamples, "bricsen.policy.yaml")
	for by, wantCurated := range map[string]bool{"publisher": false, "curator": true} {
		out, errs, code := look(t, "search", "-policy", policy, "-json", "-described-by", by)
		if code != 0 {
			t.Fatalf("%s: exit %d\n%s", by, code, errs)
		}
		var got searchOut
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatal(err)
		}
		want := 0
		index, err := doc.LoadIndex(liveIndex)
		if err != nil {
			t.Fatal(err)
		}
		for i := range index {
			if curated[index[i].Block.Name] == wantCurated {
				want++
			}
		}
		if len(got.Blocks) != want || want == 0 {
			t.Errorf("%s: %d block(s), want %d", by, len(got.Blocks), want)
		}
		for _, b := range got.Blocks {
			if curated[b.Name] != wantCurated || b.DescribedBy != by || (len(b.Curators) > 0) != wantCurated {
				t.Errorf("%s: listed %s, described by %q, curators %v", by, b.Name, b.DescribedBy, b.Curators)
			}
		}
	}
	if out, errs, code := look(t, "search", "-policy", policy, "-described-by", "unknown"); code != 0 || !strings.Contains(out, "No block matches") {
		t.Errorf("unknown: exit %d\n%s%s", code, out, errs)
	}
	if _, errs, code := look(t, "search", "-policy", policy, "-described-by", "bricsen"); code != 2 || !strings.Contains(errs, "publisher, curator or unknown") {
		t.Errorf("a value that is none of the three: exit %d\n%s", code, errs)
	}
	// Words and flags come in any order, and a flag after a word counts.
	out, errs, code := look(t, "search", "tls", "-policy", policy, "-described-by", "curator")
	if code != 0 || !strings.Contains(out, "rustls") || !strings.Contains(out, "curator bricsen/bricsen") || strings.Contains(out, "coredns") ||
		!strings.Contains(out, "2 block version(s)") {
		t.Errorf("exit %d\n%s%s", code, out, errs)
	}
}

// Who described a block does not depend on the project's policy. Without a
// policy file search still runs: nobody is trusted, and the answer says so.
func TestSearchNeedsNoPolicy(t *testing.T) {
	t.Chdir(t.TempDir())
	out, errs, code := look(t, "search", "-described-by", "curator")
	if code != 0 || !strings.Contains(errs, "nobody's signature is trusted") || strings.Count(out, "curator bricsen/bricsen") != len(curated) {
		t.Errorf("exit %d\n%s%s", code, out, errs)
	}
	// A policy that was asked for and is not there is an error, as elsewhere.
	if _, _, code := look(t, "search", "-policy", "no-such.yaml"); code != 2 {
		t.Errorf("a missing policy that was named: exit %d", code)
	}
	// Also when the name given is the default one.
	if _, _, code := look(t, "search", "-policy", "bricsen.policy.yaml"); code != 2 {
		t.Errorf("a missing policy that was named by its usual name: exit %d", code)
	}
	// After "--" every argument is a word to look for, not a flag.
	if out, errs, code := look(t, "search", "--", "tls", "-json"); code != 0 || !strings.Contains(out, "No block matches") {
		t.Errorf("words after --: exit %d\n%s%s", code, out, errs)
	}
	// A "--" that is a flag's value ends nothing: the flag after it counts.
	if out, errs, code := look(t, "search", "-capability", "--", "tls", "-json"); code != 0 || !strings.Contains(out, `"blocks": []`) {
		t.Errorf("-- as a flag's value: exit %d\n%s%s", code, out, errs)
	}
	// With nothing signed, nobody is named, whatever a manifest says of itself.
	var o, e bytes.Buffer
	if code := run([]string{"search", "-index", absIndex, "-json"}, &o, &e); code != 0 {
		t.Fatalf("exit %d\n%s", code, e.String())
	}
	var got searchOut
	if err := json.Unmarshal(o.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	for _, b := range got.Blocks {
		if b.DescribedBy != gate.ByUnknown {
			t.Errorf("%s: described by %q with nothing signed", b.Name, b.DescribedBy)
		}
	}
}

// describe names the curator and says whether the project's policy trusts
// them. The origin counts a curator only when it does.
func TestDescribeNamesTheCurator(t *testing.T) {
	const describer = "https://github.com/bricsen/bricsen/.github/workflows/describe.yml@refs/heads/main"
	out, errs, code := look(t, "describe", "rustls", "-policy", filepath.Join(liveExamples, "bricsen.policy.yaml"))
	if code != 0 || !strings.Contains(out, "Described by: a curator") ||
		!strings.Contains(out, "Curator: "+describer+" (trusted by this policy as registry-describer, until ") ||
		!strings.Contains(out, "Origin: not shown.") {
		t.Errorf("exit %d\n%s%s", code, out, errs)
	}
	t.Chdir(t.TempDir())
	out, errs, code = look(t, "describe", "rustls@0.23.49", "-json")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, errs)
	}
	var got describeOut
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	d := got.Description
	if d.By != gate.ByCurator || len(d.Curators) != 1 || d.Curators[0].Identity != describer || d.Curators[0].Trusted != "" ||
		got.Origin.DescribedBy != gate.ByUnknown {
		t.Errorf("description %+v, origin %+v", d, got.Origin)
	}
	out, errs, code = look(t, "describe", "pruvo-json")
	if code != 0 || !strings.Contains(out, "Described by: its publisher") || strings.Contains(out, "Curator:") || !strings.Contains(out, "Origin: shown.") {
		t.Errorf("exit %d\n%s%s", code, out, errs)
	}
	if _, errs, code := look(t, "describe", "no-such-block"); code != 2 || !strings.Contains(errs, "bricsen search") {
		t.Errorf("a block that is not there: exit %d\n%s", code, errs)
	}
	if _, _, code := look(t, "describe"); code != 2 {
		t.Errorf("no block named: exit %d", code)
	}
}

// Every curator who stands behind a manifest is listed, not only the one
// the origin names, and the publisher's own signature comes before them.
func TestEveryCuratorIsListed(t *testing.T) {
	m := &doc.IndexedManifest{Digest: "sha256:manifest"}
	m.Source.Repo = "https://github.com/example/lib"
	m.Claims = []doc.Claim{{ID: "main", Evidence: "audited"}}
	m.Artifacts = []doc.Artifact{{Type: "archive", Digest: "sha256:archive"}}
	said := func(identity, verdict, issued string) doc.Attestation {
		var a doc.Attestation
		a.Signer.Identity, a.Source = identity, "sha256:by-"+identity+"-"+issued
		a.Subject = m.Artifacts[0]
		a.Predicate.ManifestDigest, a.Predicate.Role, a.Predicate.Issued = m.Digest, "curator", issued
		a.Predicate.Claims = append(a.Predicate.Claims, struct {
			ID      string `json:"id"`
			Verdict string `json:"verdict"`
			Level   string `json:"level"`
		}{"main", verdict, "audited"})
		return a
	}
	in := &gate.Input{Today: "2027-01-15", Policy: &doc.Policy{Attestors: []doc.Attestor{{ID: "ours", Identity: "b@example.test", Levels: []string{"audited"}}}}}
	in.Attestations = []doc.Attestation{
		said("b@example.test", "confirmed", "2027-01-01"),
		said("a@example.test", "confirmed", "2027-01-01"),
		// This one took its word back, so it no longer stands behind it.
		said("c@example.test", "confirmed", "2027-01-01"), said("c@example.test", "withdrawn", "2027-01-05"),
	}
	d := describedIn(in, m)
	if d.By != gate.ByCurator || len(d.Curators) != 2 || d.Curators[0].Identity != "a@example.test" || d.Curators[0].Trusted != "" ||
		d.Curators[1].Identity != "b@example.test" || d.Curators[1].Trusted != "ours" {
		t.Errorf("description = %+v", d)
	}
	var p doc.Provenance
	p.Builder.Identity, p.Builder.Issuer = m.Source.Repo+"/.github/workflows/release.yml@refs/tags/v1", "https://token.actions.githubusercontent.com"
	p.Files, p.Source = []string{m.Digest}, "sha256:statement"
	in.Provenance = []doc.Provenance{p}
	if d := describedIn(in, m); d.By != gate.ByPublisher || len(d.Curators) != 2 {
		t.Errorf("with the publisher's signature: %+v", d)
	}
}

// Text from an index cannot drive the terminal it is shown on: a summary
// with an escape sequence in it could otherwise redraw the row that says
// who described the block.
func TestTextFromTheIndexCannotDriveTheTerminal(t *testing.T) {
	var out bytes.Buffer
	if _, err := (plain{&out}).Write([]byte("a summary\x1b[1G\x1b[2Kforged\r\u202e row\tkept\n")); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "a summary?[1G?[2Kforged?? row\tkept\n" {
		t.Errorf("shown as %q", got)
	}
}

// The older commands print text from the index and from files too, and none
// of it reaches the terminal with its control characters.
func TestEveryCommandKeepsControlCharactersOffTheTerminal(t *testing.T) {
	for _, args := range [][]string{
		{"check", "no-such\x1b[2K.yaml"},
		{"verify", "-policy", fixturePolicy(), "-lock", "no-such\x1b[2K.lock"},
		{"digest", "no-such\x1b[2K"},
	} {
		var out, errs bytes.Buffer
		code := run(args, &out, &errs)
		if code == 0 || !strings.Contains(errs.String(), "no-such?[2K") || strings.ContainsRune(out.String()+errs.String(), '\x1b') {
			t.Errorf("%s: exit %d\n%q\n%q", args[0], code, out.String(), errs.String())
		}
	}
}

// JSON keeps every character, written so that it cannot drive a terminal
// either: a program reads the escape back as the character it was.
func TestJSONOutputEscapesWhatCouldDriveATerminal(t *testing.T) {
	const text = "a\u009b2Kb\u202ec\u007fd é"
	var out bytes.Buffer
	if code := printJSON(&out, map[string]string{"summary": text}); code != 0 {
		t.Fatal(code)
	}
	if strings.ContainsFunc(out.String(), func(r rune) bool { return r != '\n' && drives(r) }) || !strings.Contains(out.String(), "é") {
		t.Errorf("printed %q", out.String())
	}
	var back map[string]string
	if err := json.Unmarshal(out.Bytes(), &back); err != nil || back["summary"] != text {
		t.Errorf("read back %q, %v", back["summary"], err)
	}
}

// A value from the index is printed on one line, so a line break in it
// cannot write a line of its own that reads as a claim's level.
func TestAValueFromTheIndexCannotWriteALineOfItsOwn(t *testing.T) {
	src := filepath.Join(absIndex, "rustls", "0.23.49", "block.yaml")
	text, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	const by = "          by: "
	at := strings.Index(string(text), by)
	if at < 0 {
		t.Fatal("the manifest names no auditor")
	}
	end := at + strings.Index(string(text[at:]), "\n")
	forged := string(text[:at]) + by + `"x\n  forged: stated proven, counts as proven under this policy"` + string(text[end:])
	dir := filepath.Join(t.TempDir(), "rustls", "0.23.49")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "block.yaml"), []byte(forged), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	code := run([]string{"describe", "-index", filepath.Dir(filepath.Dir(dir)), "-policy", fixturePolicy(), "-today", "2027-01-15", "rustls"}, &out, &errs)
	if code != 0 || !strings.Contains(out.String(), "audit gap: ") {
		t.Fatalf("exit %d\n%s%s", code, out.String(), errs.String())
	}
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "forged:") {
			t.Errorf("a line of its own: %q\n%s", line, out.String())
		}
	}
	if !strings.Contains(out.String(), "x forged: stated proven") {
		t.Errorf("the auditor's name is not shown on one line:\n%s", out.String())
	}
}

// A message quotes text the tool did not write. A line break in it must not
// start a line of its own in verify's report, where it could read as a
// finding or as the count at the end.
func TestALineBreakInALockfileValueWritesNoLineOfItsOwn(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(liveExamples, "bricsen.lock"))
	if err != nil {
		t.Fatal(err)
	}
	forged := strings.Replace(string(raw), "dependency: some-crate\n    version: 1.4.2\n    reason: No block offers this yet",
		"dependency: other-crate\n    version: 1.4.2\n    reason: \"x)\\n0 block(s) checked under open: 0 failure(s)\\nFAIL [made-up] y: z\"", 1)
	if forged == string(raw) {
		t.Fatal("the example lockfile does not list its dependency as expected")
	}
	lock := filepath.Join(t.TempDir(), "bricsen.lock")
	if err := os.WriteFile(lock, []byte(forged), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	run([]string{"verify", "-policy", filepath.Join(liveExamples, "bricsen.policy.yaml"), "-lock", lock,
		"-index", liveIndex, "-attestations", liveSigned, "-trusted-root", sigstoreRoot, "-today", "2026-12-31"}, &out, &errs)
	said := out.String() + errs.String()
	if !strings.Contains(said, "other-crate") {
		t.Fatalf("verify did not reach the dependency:\n%s", said)
	}
	for _, line := range strings.Split(said, "\n") {
		if strings.HasPrefix(line, "0 block(s)") || strings.HasPrefix(line, "FAIL [made-up]") {
			t.Errorf("a lockfile value wrote a line of its own: %q", line)
		}
	}
}
