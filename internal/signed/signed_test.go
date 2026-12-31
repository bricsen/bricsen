package signed

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/testing/ca"

	"github.com/bricsen/bricsen/internal/doc"
	"github.com/bricsen/bricsen/internal/gate"
)

const (
	identity = "https://github.com/bricsen/bricsen/.github/workflows/attest.yml@refs/heads/main"
	issuer   = "https://token.actions.githubusercontent.com"
	commit   = "b24053805dcbaaf4de8b5e6cd7c6b5ee9ab9ec8f"
	repo     = "https://github.com/thepolytheist/pruvo"
)

var zeros = "sha256:" + strings.Repeat("0", 64)

func predicate() map[string]any {
	return map[string]any{
		"manifest_digest": zeros,
		"role":            "re-runner",
		"basis":           "first-hand",
		"claims":          []any{map[string]any{"id": "json-parse-exact", "verdict": "confirmed", "level": "proven"}},
		"issued":          "2027-01-12",
	}
}

func statement(t *testing.T, predicateType string, subjects []any, pred any) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       subjects,
		"predicateType": predicateType,
		"predicate":     pred,
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func gitSubject() []any {
	return []any{map[string]any{"name": repo, "digest": map[string]any{"gitCommit": commit}}}
}

func digestOf(kind, value string) []any {
	return []any{map[string]any{"name": "x", "digest": map[string]any{kind: value}}}
}

func TestASignedStatementBecomesAnAttestation(t *testing.T) {
	sigstore, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatal(err)
	}
	entity, err := sigstore.Attest(identity, issuer, statement(t, PredicateType, gitSubject(), predicate()))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Attestation(entity, sigstore, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if a.Signer.Identity != identity || a.Signer.Issuer != issuer {
		t.Errorf("signer = %+v", a.Signer)
	}
	if a.Subject.Pin() != "gitCommit:"+commit || a.Subject.Repo != repo {
		t.Errorf("subject = %+v", a.Subject)
	}
	p := a.Predicate
	if p.ManifestDigest != zeros || p.Role != "re-runner" || p.Basis != "first-hand" || p.Issued != "2027-01-12" ||
		len(p.Claims) != 1 || p.Claims[0].ID != "json-parse-exact" || p.Claims[0].Level != "proven" {
		t.Errorf("predicate = %+v", p)
	}
}

func TestADigestSubject(t *testing.T) {
	sigstore, _ := ca.NewVirtualSigstore()
	hex := strings.Repeat("ab", 32)
	subjects := []any{map[string]any{"name": "ghcr.io/example/proxy", "digest": map[string]any{"sha256": hex}}}
	entity, err := sigstore.Attest(identity, issuer, statement(t, PredicateType, subjects, predicate()))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Attestation(entity, sigstore, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if a.Subject.Pin() != "sha256:"+hex {
		t.Errorf("subject = %+v", a.Subject)
	}
}

func TestWhatIsRefused(t *testing.T) {
	sigstore, _ := ca.NewVirtualSigstore()
	other, _ := ca.NewVirtualSigstore()

	offSchema := predicate()
	offSchema["role"] = "bystander"
	two := append(gitSubject(), gitSubject()...)
	md5 := []any{map[string]any{"name": "x", "digest": map[string]any{"md5": "00"}}}

	retype := func(to any) []byte {
		var st map[string]any
		if err := json.Unmarshal(statement(t, PredicateType, gitSubject(), predicate()), &st); err != nil {
			t.Fatal(err)
		}
		if to == nil {
			delete(st, "_type")
		} else {
			st["_type"] = to
		}
		raw, err := json.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	cases := []struct {
		name string
		body []byte
		want string
	}{
		{"no statement type", retype(nil), "statement type"},
		{"another statement type", retype("https://example.com/Statement/v9"), "statement type"},
		{"another predicate type", statement(t, "https://slsa.dev/provenance/v1", gitSubject(), predicate()), "predicate type"},
		{"two subjects", statement(t, PredicateType, two, predicate()), "exactly one"},
		{"no usable digest", statement(t, PredicateType, md5, predicate()), "neither"},
		{"a sha256 digest that is not one", statement(t, PredicateType, digestOf("sha256", "xyz"), predicate()), "64 lower-case hex"},
		{"a sha256 digest in capitals", statement(t, PredicateType, digestOf("sha256", strings.Repeat("AB", 32)), predicate()), "64 lower-case hex"},
		{"a commit that is not one", statement(t, PredicateType, digestOf("gitCommit", "main"), predicate()), "40 lower-case hex"},
		{"a predicate off schema", statement(t, PredicateType, gitSubject(), offSchema), "off schema"},
	}
	for _, c := range cases {
		entity, err := sigstore.Attest(identity, issuer, c.body)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Attestation(entity, sigstore, Options{}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want an error with %q", c.name, err, c.want)
		}
	}

	// Signed by a certificate authority this verifier does not trust.
	entity, err := other.Attest(identity, issuer, statement(t, PredicateType, gitSubject(), predicate()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Attestation(entity, sigstore, Options{}); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Errorf("an untrusted signer: got %v", err)
	}

	// The test authority logs no certificates, so asking for that proof must fail closed.
	entity, _ = sigstore.Attest(identity, issuer, statement(t, PredicateType, gitSubject(), predicate()))
	if _, err := Attestation(entity, sigstore, Options{RequireSCT: true}); err == nil {
		t.Error("a certificate with no log proof was accepted when one was required")
	}
}

// The identity the gate matches against the policy is the one the certificate
// proves, not anything the statement says about itself.
func TestTheGateTrustsOnlyTheProvenIdentity(t *testing.T) {
	sigstore, _ := ca.NewVirtualSigstore()
	var m doc.IndexedManifest
	m.Block.Name, m.Block.Version = "pruvo-json", "1"
	m.Digest = zeros
	artifact := doc.Artifact{Type: "git", Repo: repo, Commit: commit}
	policy := &doc.Policy{Trust: "trusted-only", Attestors: []doc.Attestor{
		{ID: "curator", Identity: identity, Issuer: issuer, Levels: []string{"proven"}},
	}}
	level := func(signer string) string {
		entity, err := sigstore.Attest(signer, issuer, statement(t, PredicateType, gitSubject(), predicate()))
		if err != nil {
			t.Fatal(err)
		}
		a, err := Attestation(entity, sigstore, Options{})
		if err != nil {
			t.Fatal(err)
		}
		in := &gate.Input{Policy: policy, Attestations: []doc.Attestation{*a}, Today: "2027-01-15"}
		return gate.EffectiveLevel(in, &m, artifact, "json-parse-exact", "proven").Any
	}
	if got := level(identity); got != "proven" {
		t.Errorf("the trusted workflow: %s", got)
	}
	if got := level("https://github.com/someone-else/fork/.github/workflows/attest.yml@refs/heads/main"); got != "asserted" {
		t.Errorf("another workflow: %s", got)
	}
}

func TestLoadDirReportsWhatItRejects(t *testing.T) {
	sigstore, _ := ca.NewVirtualSigstore()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "broken.sigstore.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ignored.yaml"), []byte("x: 1"), 0o644); err != nil {
		t.Fatal(err)
	}
	good, bad, err := LoadDir(dir, sigstore)
	if err != nil || len(good) != 0 || len(bad) != 1 || filepath.Base(bad[0].Path) != "broken.sigstore.json" {
		t.Errorf("good=%d bad=%v err=%v", len(good), bad, err)
	}
}

func TestLoadDirRefusesAMissingFolder(t *testing.T) {
	sigstore, _ := ca.NewVirtualSigstore()
	if _, _, err := LoadDir(filepath.Join(t.TempDir(), "nowhere"), sigstore); err == nil {
		t.Error("a missing folder was read as an empty one")
	}
}

// One subject may carry a commit and a digest. Which one counts depends on
// the artifact: an image is its digest, even when it says what commit it was
// built from, and a git artifact is its commit.
func TestASubjectWithBothPinsIsReadAgainstTheArtifact(t *testing.T) {
	sigstore, _ := ca.NewVirtualSigstore()
	hex := strings.Repeat("ab", 32)
	other := strings.Repeat("cd", 32)
	subjects := []any{map[string]any{"name": "ghcr.io/example/proxy", "digest": map[string]any{"gitCommit": commit, "sha256": hex}}}
	entity, err := sigstore.Attest(identity, issuer, statement(t, PredicateType, subjects, predicate()))
	if err != nil {
		t.Fatal(err)
	}
	both, err := Attestation(entity, sigstore, Options{})
	if err != nil {
		t.Fatal(err)
	}
	entity, _ = sigstore.Attest(identity, issuer, statement(t, PredicateType, gitSubject(), predicate()))
	source, err := Attestation(entity, sigstore, Options{})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name     string
		subject  doc.Artifact
		artifact doc.Artifact
		want     bool
	}{
		{"both, against the image alone", both.Subject, doc.Artifact{Type: "oci-image", Ref: "x", Digest: "sha256:" + hex}, true},
		{"both, against the image and its commit", both.Subject, doc.Artifact{Type: "oci-image", Ref: "x", Commit: commit, Digest: "sha256:" + hex}, true},
		{"both, against the source", both.Subject, doc.Artifact{Type: "git", Repo: repo, Commit: commit}, true},
		{"both, against another image from the commit", both.Subject, doc.Artifact{Type: "oci-image", Ref: "x", Commit: commit, Digest: "sha256:" + other}, false},
		{"the source, against an image from the commit", source.Subject, doc.Artifact{Type: "oci-image", Ref: "x", Commit: commit, Digest: "sha256:" + hex}, false},
		{"the source, against the source", source.Subject, doc.Artifact{Type: "git", Repo: repo, Commit: commit}, true},
		{"both, against an artifact with no pin", both.Subject, doc.Artifact{Type: "git", Repo: repo}, false},
	}
	for _, c := range cases {
		if got := c.subject.Is(c.artifact); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

// A link to nothing is one bad entry, not a reason to drop the folder.
func TestLoadDirGoesOnPastALinkToNothing(t *testing.T) {
	sigstore, _ := ca.NewVirtualSigstore()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "broken.sigstore.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "gone"), filepath.Join(dir, "dangling.sigstore.json")); err != nil {
		t.Skip("links are not available here:", err)
	}
	_, bad, err := LoadDir(dir, sigstore)
	if err != nil || len(bad) != 2 {
		t.Errorf("bad=%v err=%v", bad, err)
	}
}

// Signing tools still write the older statement type for a custom predicate.
func TestAnOlderStatementTypeIsRead(t *testing.T) {
	sigstore, _ := ca.NewVirtualSigstore()
	var st map[string]any
	if err := json.Unmarshal(statement(t, PredicateType, gitSubject(), predicate()), &st); err != nil {
		t.Fatal(err)
	}
	st["_type"] = "https://in-toto.io/Statement/v0.1"
	raw, _ := json.Marshal(st)
	entity, err := sigstore.Attest(identity, issuer, raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Attestation(entity, sigstore, Options{}); err != nil {
		t.Error(err)
	}
}

// A rejected bundle is still part of what was offered, so it is handed back
// with the digest of the bytes that were read. A link to nothing has none.
func TestLoadDirNamesARejectedBundleByItsBytes(t *testing.T) {
	sigstore, _ := ca.NewVirtualSigstore()
	dir := t.TempDir()
	raw := []byte(`{"not":"a bundle"}`)
	if err := os.WriteFile(filepath.Join(dir, "broken.sigstore.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	linked := os.Symlink(filepath.Join(dir, "gone"), filepath.Join(dir, "dangling.sigstore.json")) == nil
	_, bad, err := LoadDir(dir, sigstore)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range bad {
		switch filepath.Base(r.Path) {
		case "broken.sigstore.json":
			if r.Digest != doc.Digest(raw) {
				t.Errorf("the rejected bundle has digest %q", r.Digest)
			}
		case "dangling.sigstore.json":
			if r.Digest != "" {
				t.Errorf("a link to nothing has digest %q", r.Digest)
			}
		}
	}
	if want := map[bool]int{true: 2, false: 1}[linked]; len(bad) != want {
		t.Errorf("%d rejected, want %d", len(bad), want)
	}
}
