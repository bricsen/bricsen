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
