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

	cases := []struct {
		name string
		body []byte
		want string
	}{
		{"another predicate type", statement(t, "https://slsa.dev/provenance/v1", gitSubject(), predicate()), "predicate type"},
		{"two subjects", statement(t, PredicateType, two, predicate()), "exactly one"},
		{"no usable digest", statement(t, PredicateType, md5, predicate()), "neither"},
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
