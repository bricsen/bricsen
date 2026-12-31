package attest

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/testing/ca"

	"github.com/bricsen/bricsen/internal/doc"
	"github.com/bricsen/bricsen/internal/gate"
	"github.com/bricsen/bricsen/internal/signed"
)

const repoRoot = "../.."

// The example attestor, as examples/bricsen.policy.yaml trusts it.
const (
	identity = "https://github.com/bricsen/bricsen/.github/workflows/attest.yml@refs/heads/main"
	issuer   = "https://token.actions.githubusercontent.com"
)

func block(t *testing.T) *doc.IndexedManifest {
	t.Helper()
	index, err := doc.LoadIndex(filepath.Join(repoRoot, "index"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range index {
		if index[i].Block.Name == "pruvo-json" {
			return &index[i]
		}
	}
	t.Fatal("the index has no pruvo-json")
	return nil
}

// request says what examples/attestations/pruvo-json.re-runner.yaml says.
func request(t *testing.T) Request {
	b := block(t)
	artifact, err := PickArtifact(b, "")
	if err != nil {
		t.Fatal(err)
	}
	return Request{
		Block: b, Artifact: artifact, Role: "re-runner", Basis: "first-hand",
		Claims: []Claim{
			{"json-parse-exact", "confirmed", "proven"},
			{"json-parse-bounded-work", "confirmed", "proven"},
			{"json-no-panics", "confirmed", "proven"},
			{"json-strict-exact", "confirmed", "proven"},
		},
		Evidence: []Evidence{{"ci-run", "https://github.com/bricsen/bricsen/actions/runs/0"}},
		Issued:   "2027-01-12", Expires: "2028-01-12",
	}
}

// What attest writes, once signed, is what verify reads: the same attestation
// as the hand-written example, and one the example project's gate accepts.
func TestAStatementSurvivesSigningAndVerifying(t *testing.T) {
	body, err := Statement(request(t))
	if err != nil {
		t.Fatal(err)
	}
	sigstore, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatal(err)
	}
	entity, err := sigstore.Attest(identity, issuer, body)
	if err != nil {
		t.Fatal(err)
	}
	got, err := signed.Attestation(entity, sigstore, signed.Options{})
	if err != nil {
		t.Fatal(err)
	}

	examples, err := doc.LoadAttestations(filepath.Join(repoRoot, "examples", "attestations"))
	if err != nil || len(examples) != 1 {
		t.Fatalf("examples: %d, %v", len(examples), err)
	}
	want := examples[0]
	if got.Signer != want.Signer || got.Subject.Pin() != want.Subject.Pin() || got.Subject.Repo != want.Subject.Repo ||
		!reflect.DeepEqual(got.Predicate, want.Predicate) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}

	in := &gate.Input{Today: "2027-01-15", Attestations: []doc.Attestation{*got}}
	if in.Policy, in.PolicyDigest, err = doc.LoadPolicy(filepath.Join(repoRoot, "examples", "bricsen.policy.yaml")); err != nil {
		t.Fatal(err)
	}
	if in.Lock, err = doc.LoadLock(filepath.Join(repoRoot, "examples", "bricsen.lock")); err != nil {
		t.Fatal(err)
	}
	if in.Index, err = doc.LoadIndex(filepath.Join(repoRoot, "index")); err != nil {
		t.Fatal(err)
	}
	if findings := gate.Evaluate(in); len(findings) != 0 {
		t.Errorf("the gate found: %v", findings)
	}
}

func TestTheStatementNamesTheBlockAsIndexed(t *testing.T) {
	r := request(t)
	body, err := Statement(r)
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		Type          string `json:"_type"`
		PredicateType string `json:"predicateType"`
		Subject       []struct {
			Name   string            `json:"name"`
			Digest map[string]string `json:"digest"`
		} `json:"subject"`
		Predicate struct {
			ManifestDigest string `json:"manifest_digest"`
		} `json:"predicate"`
	}
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatal(err)
	}
	if st.Type != StatementType || st.PredicateType != signed.PredicateType || len(st.Subject) != 1 ||
		st.Subject[0].Name != r.Artifact.Repo || st.Subject[0].Digest["gitCommit"] != r.Artifact.Commit ||
		st.Predicate.ManifestDigest != r.Block.Digest {
		t.Errorf("statement = %s", body)
	}
}

func TestAContainerIsNamedByItsDigest(t *testing.T) {
	r := request(t)
	hex := strings.Repeat("ab", 32)
	r.Artifact = doc.Artifact{Type: "oci", Ref: "ghcr.io/example/proxy", Digest: "sha256:" + hex}
	body, err := Statement(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"sha256": "`+hex+`"`) || !strings.Contains(string(body), `"name": "ghcr.io/example/proxy"`) {
		t.Errorf("statement = %s", body)
	}
}

func TestWhatStatementRefuses(t *testing.T) {
	cases := []struct {
		name   string
		change func(*Request)
		want   string
	}{
		{"a claim the block does not make", func(r *Request) { r.Claims[0].ID = "json.is-fast" }, "makes no claim"},
		{"a claim named twice", func(r *Request) { r.Claims[1].ID = r.Claims[0].ID }, "twice"},
		{"no claims", func(r *Request) { r.Claims = nil }, "at least one"},
		{"a confirmation with no level", func(r *Request) { r.Claims[0].Level = "" }, "level"},
		{"a level that is not on the ladder", func(r *Request) { r.Claims[0].Level = "certain" }, "level"},
		{"confirming at asserted", func(r *Request) { r.Claims[0].Level = "asserted" }, "level"},
		{"an unknown role", func(r *Request) { r.Role = "bystander" }, "role"},
		{"an unknown basis", func(r *Request) { r.Basis = "hearsay" }, "basis"},
		{"an unknown kind of evidence", func(r *Request) { r.Evidence[0].Type = "tweet" }, "type"},
		{"evidence that is not a URL", func(r *Request) { r.Evidence[0].URL = "see my notes" }, "url"},
		{"an issue date that is not a date", func(r *Request) { r.Issued = "yesterday" }, "issued"},
		{"expiry before issue", func(r *Request) { r.Expires = "2027-01-01" }, "not after"},
		{"an artifact with no pin", func(r *Request) { r.Artifact = doc.Artifact{Type: "crate", Name: "x"} }, "nothing to attest"},
	}
	for _, c := range cases {
		r := request(t)
		c.change(&r)
		if _, err := Statement(r); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want an error with %q", c.name, err, c.want)
		}
	}
}

func TestADisputeNeedsNoLevel(t *testing.T) {
	r := request(t)
	r.Claims = []Claim{{ID: "json-termination", Verdict: "disputed"}, {ID: "json-no-panics", Verdict: "withdrawn"}}
	if _, err := Statement(r); err != nil {
		t.Error(err)
	}
}

func TestPickArtifact(t *testing.T) {
	git := doc.Artifact{Type: "git", Repo: "https://example.com/r", Commit: strings.Repeat("a", 40)}
	oci := doc.Artifact{Type: "oci", Ref: "ghcr.io/x/y", Digest: "sha256:" + strings.Repeat("b", 64)}
	var one, two, none doc.IndexedManifest
	one.Artifacts = []doc.Artifact{git}
	two.Artifacts = []doc.Artifact{git, oci}

	if a, err := PickArtifact(&one, ""); err != nil || a != git {
		t.Errorf("the only artifact: %+v, %v", a, err)
	}
	if _, err := PickArtifact(&two, ""); err == nil || !strings.Contains(err.Error(), oci.Digest) {
		t.Errorf("two artifacts, none named: %v", err)
	}
	if a, err := PickArtifact(&two, oci.Digest); err != nil || a != oci {
		t.Errorf("named by digest: %+v, %v", a, err)
	}
	if a, err := PickArtifact(&two, "gitCommit:"+git.Commit); err != nil || a != git {
		t.Errorf("named by commit: %+v, %v", a, err)
	}
	if _, err := PickArtifact(&two, "sha256:"+strings.Repeat("c", 64)); err == nil {
		t.Error("an artifact the block does not list was accepted")
	}
	if _, err := PickArtifact(&none, ""); err == nil {
		t.Error("a block with no artifacts was accepted")
	}
}

func TestGitHubToken(t *testing.T) {
	answer, status := `{"value":"the-token"}`, http.StatusOK
	var gotAuth, gotAudience, gotOther string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotAudience, gotOther = r.Header.Get("Authorization"), r.URL.Query().Get("audience"), r.URL.Query().Get("api-version")
		w.WriteHeader(status)
		w.Write([]byte(answer))
	}))
	defer server.Close()
	ctx := context.Background()

	token, err := GitHubToken(ctx, server.URL+"/token?api-version=2", "request-secret")
	if err != nil || token != "the-token" {
		t.Fatalf("token %q, %v", token, err)
	}
	if gotAuth != "Bearer request-secret" || gotAudience != "sigstore" || gotOther != "2" {
		t.Errorf("request: auth %q, audience %q, api-version %q", gotAuth, gotAudience, gotOther)
	}

	answer = `{}`
	if _, err := GitHubToken(ctx, server.URL, "x"); err == nil {
		t.Error("an answer with no token was accepted")
	}
	answer, status = `{"value":"the-token"}`, http.StatusForbidden
	if _, err := GitHubToken(ctx, server.URL, "x"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("a refusal: %v", err)
	}
}

func TestSignNeedsAnIdentity(t *testing.T) {
	if _, _, err := Sign(context.Background(), []byte("{}"), "", nil, nil); err == nil {
		t.Error("signing with no identity token did not fail")
	}
}
