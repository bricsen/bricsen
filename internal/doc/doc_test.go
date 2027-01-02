package doc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseKeepsDatesAsText(t *testing.T) {
	v, err := Parse([]byte("issued: 2027-01-12\ncount: 3\nok: true\nnone: ~\n"))
	if err != nil {
		t.Fatal(err)
	}
	m := v.(map[string]any)
	if m["issued"] != "2027-01-12" {
		t.Errorf("issued = %#v", m["issued"])
	}
	if m["ok"] != true || m["none"] != nil {
		t.Errorf("got %#v", m)
	}
}

func TestParseRefusesARepeatedKey(t *testing.T) {
	if _, err := Parse([]byte("trust: open\ntrust: trusted-only\n")); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("got %v", err)
	}
}

func TestValidate(t *testing.T) {
	good, _ := Parse([]byte("schema: bricsen/policy/v0\ntrust: open\n"))
	if err := Validate(PolicySchema, good); err != nil {
		t.Errorf("a good policy was refused: %v", err)
	}
	for name, text := range map[string]string{
		"an unknown trust level": "schema: bricsen/policy/v0\ntrust: sometimes\n",
		"an unknown key":         "schema: bricsen/policy/v0\ntrust: open\nextra: 1\n",
		"a bad date":             "schema: bricsen/policy/v0\ntrust: open\nexceptions:\n  - {dependency: x, reason: y, expires: soon}\n",
	} {
		v, _ := Parse([]byte(text))
		if err := Validate(PolicySchema, v); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// The lockfile's artifact comes from the manifest schema, by reference.
	lock, _ := Parse([]byte("schema: bricsen/lock/v0\npolicy_digest: sha256:" + strings.Repeat("0", 64) +
		"\nblocks:\n  - name: x\n    version: '1'\n    artifact: {type: crate}\n    manifest_digest: sha256:" +
		strings.Repeat("0", 64) + "\n    relied_on: []\n"))
	if err := Validate(LockSchema, lock); err == nil {
		t.Error("a crate artifact without a digest was accepted")
	}
}

func TestDigest(t *testing.T) {
	if got := Digest(nil); got != "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Errorf("got %s", got)
	}
}

// A second YAML document would never be checked or used, so a file that holds
// one is refused rather than half read.
func TestParseRefusesASecondDocument(t *testing.T) {
	if _, err := Parse([]byte("trust: open\n---\ntrust: trusted-only\n")); err == nil || !strings.Contains(err.Error(), "more than one") {
		t.Errorf("got %v", err)
	}
	if _, err := Parse([]byte("---\ntrust: open\n")); err != nil {
		t.Errorf("one document with a leading marker: %v", err)
	}
	if _, err := Parse([]byte("# only a comment\n")); err == nil {
		t.Error("an empty document was accepted")
	}
}

func TestLoadPolicyRefusesARepeatedAttestorID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bricsen.policy.yaml")
	policy := `schema: bricsen/policy/v0
trust: open
attestors:
  - {id: ops, identity: "https://example.test/a", levels: [tested]}
  - {id: ops, identity: "https://example.test/b", levels: [tested]}
`
	if err := os.WriteFile(path, []byte(policy), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadPolicy(path); err == nil || !strings.Contains(err.Error(), `"ops" is used twice`) {
		t.Errorf("got %v", err)
	}
}

// A folder that is not there is an error, not an empty index.
func TestAMissingFolderIsNotAnEmptyOne(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nowhere")
	if _, err := LoadIndex(missing); err == nil {
		t.Error("LoadIndex accepted a missing folder")
	}
	if _, err := LoadAttestations(missing); err == nil {
		t.Error("LoadAttestations accepted a missing folder")
	}
	empty := t.TempDir()
	if index, err := LoadIndex(empty); err != nil || len(index) != 0 {
		t.Errorf("an empty folder: %v, %v", index, err)
	}
	if atts, err := LoadAttestations(empty); err != nil || len(atts) != 0 {
		t.Errorf("an empty folder: %v, %v", atts, err)
	}
}

func TestLoadPolicyRefusesTwoEntriesForOneSigner(t *testing.T) {
	write := func(second string) string {
		path := filepath.Join(t.TempDir(), "bricsen.policy.yaml")
		policy := `schema: bricsen/policy/v0
trust: open
attestors:
  - {id: one, identity: "https://example.test/a", issuer: "https://issuer.test", levels: [tested]}
  - ` + second + "\n"
		if err := os.WriteFile(path, []byte(policy), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, second := range []string{
		`{id: two, identity: "https://example.test/a", issuer: "https://issuer.test", levels: [proven]}`,
		`{id: two, identity: "https://example.test/a", levels: [proven]}`,
	} {
		if _, _, err := LoadPolicy(write(second)); err == nil || !strings.Contains(err.Error(), "match the same signer") {
			t.Errorf("%s: got %v", second, err)
		}
	}
	for _, second := range []string{
		`{id: two, identity: "https://example.test/a", issuer: "https://other.test", levels: [proven]}`,
		`{id: two, identity: "https://example.test/b", issuer: "https://issuer.test", levels: [proven]}`,
	} {
		if _, _, err := LoadPolicy(write(second)); err != nil {
			t.Errorf("%s: %v", second, err)
		}
	}
}

// A folder name is not a pattern: brackets in it mean themselves.
func TestAFolderNameIsTakenAsWritten(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "words[1]")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"b.yaml", "a.yaml", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x: 1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Files(dir, ".yaml")
	if err != nil || len(got) != 2 || filepath.Base(got[0]) != "a.yaml" || filepath.Base(got[1]) != "b.yaml" {
		t.Errorf("got %v, %v", got, err)
	}
	// The loader finds the files there, and so reports that they are not attestations.
	if _, err := LoadAttestations(dir); err == nil {
		t.Error("the files in a folder with brackets in its name were not read")
	}
	block := filepath.Join(dir, "index", "some-block", "1.0.0")
	if err := os.MkdirAll(block, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(block, "block.yaml"), []byte("x: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIndex(filepath.Join(dir, "index")); err == nil {
		t.Error("the manifest in a folder with brackets in its name was not read")
	}
}

// An index may be assembled from links: a block or a version that is a link
// to a folder is read like the folder.
func TestLoadIndexFollowsLinksToFolders(t *testing.T) {
	real, err := LoadIndex(filepath.Join("..", "testdata", "index"))
	if err != nil || len(real) == 0 {
		t.Fatalf("the repository's index: %d, %v", len(real), err)
	}
	version := filepath.Dir(real[0].Path)
	name := filepath.Dir(version)
	absName, err := filepath.Abs(name)
	if err != nil {
		t.Fatal(err)
	}
	absVersion, _ := filepath.Abs(version)

	byName := t.TempDir()
	if err := os.Symlink(absName, filepath.Join(byName, filepath.Base(name))); err != nil {
		t.Skip("this system cannot make links:", err)
	}
	byVersion := t.TempDir()
	if err := os.Mkdir(filepath.Join(byVersion, filepath.Base(name)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(absVersion, filepath.Join(byVersion, filepath.Base(name), filepath.Base(version))); err != nil {
		t.Fatal(err)
	}
	for what, dir := range map[string]string{"a linked block": byName, "a linked version": byVersion} {
		got, err := LoadIndex(dir)
		if err != nil || len(got) == 0 || got[0].Digest != real[0].Digest {
			t.Errorf("%s: %d manifest(s), %v", what, len(got), err)
		}
	}
	// A link that points nowhere is an error, not a block to skip quietly.
	if err := os.Symlink(filepath.Join(byName, "gone"), filepath.Join(byName, "broken")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIndex(byName); err == nil {
		t.Error("a broken link in the index was skipped without a word")
	}
}

// A release archive is pinned by its digest and found at its URL, so a
// manifest must give both.
func TestAnArchiveArtifactNeedsItsURLAndDigest(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "index", "pruvo-json", "0.0.0+git.b240538", "block.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	cases := map[string]struct {
		artifact map[string]any
		ok       bool
	}{
		"url and digest": {map[string]any{"type": "archive", "url": "https://example.com/v1.tar.gz", "digest": digest}, true},
		"no digest":      {map[string]any{"type": "archive", "url": "https://example.com/v1.tar.gz"}, false},
		"no url":         {map[string]any{"type": "archive", "digest": digest}, false},
	}
	for name, c := range cases {
		v, err := Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		v.(map[string]any)["artifacts"] = []any{c.artifact}
		if err := Validate(ManifestSchema, v); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// met_by has to lead somewhere a caller can go: another claim of the same
// manifest, about a named subject.
func TestMetByMustNameAnotherClaimWithASubject(t *testing.T) {
	build := func(metBy string) *Manifest {
		var m Manifest
		m.Claims = []Claim{
			{ID: "exact", Subjects: []string{"parse"}, Conditions: []Condition{{ID: "size", Enforced: "caller", MetBy: []string{metBy}}}},
			{ID: "checked", Subjects: []string{"parse_checked"}},
			{ID: "about-the-spec"},
		}
		return &m
	}
	if msg := build("checked").checkMetBy(); msg != "" {
		t.Errorf("a claim with a subject was refused: %s", msg)
	}
	for _, bad := range []string{"missing", "exact", "about-the-spec"} {
		if build(bad).checkMetBy() == "" {
			t.Errorf("met_by %q was accepted", bad)
		}
	}
	// Claims that meet each other's conditions rest on nothing, however
	// long the way round.
	loop := build("checked")
	loop.Claims[1].Conditions = []Condition{{ID: "open", Enforced: "caller", MetBy: []string{"third"}}}
	loop.Claims = append(loop.Claims, Claim{ID: "third", Subjects: []string{"open"}})
	if msg := loop.checkMetBy(); msg != "" {
		t.Errorf("a chain that ends was refused: %s", msg)
	}
	loop.Claims[3].Conditions = []Condition{{ID: "size", Enforced: "caller", MetBy: []string{"exact"}}}
	if loop.checkMetBy() == "" {
		t.Error("claims that meet each other's conditions in a ring were accepted")
	}
}

// A claim can only be about a capability the block has.
func TestAClaimIsAboutACapabilityOfItsBlock(t *testing.T) {
	var m Manifest
	m.Block.Capabilities = []string{"transport.tls"}
	m.Claims = []Claim{{ID: "whole"}, {ID: "named", Capabilities: []string{"transport.tls"}}}
	if msg := m.checkClaimCapabilities(); msg != "" {
		t.Errorf("refused: %s", msg)
	}
	m.Claims[1].Capabilities = []string{"transport.quic"}
	if m.checkClaimCapabilities() == "" {
		t.Error("a claim about a capability the block lacks was accepted")
	}
	c := Claim{Capabilities: []string{"transport.tls"}}
	if !c.About("transport.tls") || c.About("transport.quic") || !(&Claim{}).About("anything") {
		t.Error("About is wrong")
	}
	if !(&Claim{}).Whole() || !(&Claim{Extent: "whole"}).Whole() || (&Claim{Extent: "part"}).Whole() {
		t.Error("Whole is wrong")
	}
}

// The new fields are read from a manifest, and a manifest written before
// they existed stays valid and means what it meant.
func TestAManifestSaysWhatAClaimAndAnAuditCover(t *testing.T) {
	old, err := os.ReadFile(filepath.Join("..", "testdata", "index", "pruvo-json", "0.0.0+git.b240538", "block.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	write := func(text string) (string, error) {
		dir := t.TempDir()
		folder := filepath.Join(dir, "pruvo-json", "0.0.0+git.b240538")
		if err := os.MkdirAll(folder, 0o755); err != nil {
			t.Fatal(err)
		}
		return dir, os.WriteFile(filepath.Join(folder, "block.yaml"), []byte(text), 0o644)
	}
	// The claim json-parse-bounded-work, which has no review of its own.
	const at = "    evidence: proven\n    proof: {same_as: json-parse-exact}\n    trusted: [verus-z3, rustc, vstd, formal-statements, loop-step-counts, allocator]\n"
	if strings.Count(string(old), at) != 1 {
		t.Fatal("the fixture changed; pick another place to add fields")
	}
	with := func(fields string) string {
		return strings.Replace(string(old), at, at+fields, 1)
	}
	good := with(`    capabilities: [serialization.json.parse]
    extent: part
    review:
      audits:
        - report: https://example.test/report.pdf
          by: Auditors Ltd
          from: "2020-05-18"
          to: "2020-06-14"
          covers: {version: 0.16.0}
          scope: The parser. The command line was left out.
          findings: Two low, both fixed in 0.17.0.
`)
	dir, err := write(good)
	if err != nil {
		t.Fatal(err)
	}
	index, err := LoadIndex(dir)
	if err != nil {
		t.Fatal(err)
	}
	c := &index[0].Claims[1]
	if c.Whole() || !c.About("serialization.json.parse") || c.About("serialization.json.ijson-check") ||
		len(c.Review.Audits) != 1 || c.Review.Audits[0].Covers.Version != "0.16.0" || c.Review.Audits[0].By != "Auditors Ltd" {
		t.Errorf("claim = %+v", c)
	}
	if c.Review.Audits[0].CoversBlock(&index[0].Manifest) {
		t.Error("an audit of another version was taken as covering the block")
	}
	for name, fields := range map[string]string{
		"a capability the block lacks": "    capabilities: [transport.tls]\n",
		"an unknown extent":            "    extent: most\n",
		"an audit that covers nothing": "    review:\n      audits:\n        - {report: \"https://example.test/r.pdf\", by: X, covers: {}}\n",
		"an audit with no auditor":     "    review:\n      audits:\n        - {report: \"https://example.test/r.pdf\", covers: {version: \"1\"}}\n",
	} {
		dir, err := write(with(fields))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := LoadIndex(dir); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// What a person reviews must be what a program and an agent read, so a file
// with a character that is not seen is refused wherever the character is.
func TestParseRefusesACharacterAReaderWouldNotSee(t *testing.T) {
	for name, raw := range map[string]string{
		"a tag character in a value":       "summary: a\U000e0069b\n",
		"a zero-width space in a key":      "sum\u200bmary: a\n",
		"a direction mark in a comment":    "summary: a # \u202e\n",
		"an escape character":              "summary: a\x1b[2J\n",
		"a byte order mark inside":         "summary: a\ufeff\n",
		"a carriage return inside a line":  "summary: a\rb\n",
		"a character written as an escape": `summary: "a\u200bb"` + "\n",
		"a line separator as an escape":    `summary: "a\u2028b"` + "\n",
	} {
		v, err := Parse([]byte(raw))
		if err == nil {
			err = checkValuesSeen(v)
		}
		if err == nil || !strings.Contains(err.Error(), "not seen") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, raw := range map[string]string{
		"a byte order mark at the start": "\ufeffsummary: a\n",
		"Windows line ends":              "summary: a\r\nother: b\r\n",
		"a tab and text in many scripts": "summary: \"a\\tb\" # \tnaïve 日本語 Ελληνικά\n",
		"a text of several lines":        "summary: |\n  one\n  two\n",
	} {
		v, err := Parse([]byte(raw))
		if err == nil {
			err = checkValuesSeen(v)
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Parse([]byte("summary: a\xff\n")); err == nil {
		t.Error("a file that is not UTF-8 was read")
	}
}
