package attest

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	rekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	prototrustroot "github.com/sigstore/protobuf-specs/gen/pb-go/trustroot/v1"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/sign"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"

	"github.com/bricsen/bricsen/internal/doc"
	"github.com/bricsen/bricsen/internal/gate"
	"github.com/bricsen/bricsen/internal/signed"
)

const repoRoot = "../.."

// fixtures holds a frozen index and examples for tests. See
// internal/testdata/README.md.
const fixtures = repoRoot + "/internal/testdata"

// The example attestor, as examples/bricsen.policy.yaml trusts it.
const (
	identity = "https://github.com/bricsen/bricsen/.github/workflows/attest.yml@refs/heads/main"
	issuer   = "https://token.actions.githubusercontent.com"
)

func block(t *testing.T) *doc.IndexedManifest {
	t.Helper()
	index, err := doc.LoadIndex(filepath.Join(fixtures, "index"))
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

// request says what the fixture attestation pruvo-json.re-runner.yaml says.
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

	examples, err := doc.LoadAttestations(filepath.Join(fixtures, "examples", "attestations"))
	if err != nil || len(examples) != 1 {
		t.Fatalf("examples: %d, %v", len(examples), err)
	}
	want := examples[0]
	if got.Signer != want.Signer || got.Subject.Pin() != want.Subject.Pin() || got.Subject.Repo != want.Subject.Repo ||
		!reflect.DeepEqual(got.Predicate, want.Predicate) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}

	in := &gate.Input{Today: "2027-01-15", Attestations: []doc.Attestation{*got}}
	if in.Policy, in.PolicyDigest, err = doc.LoadPolicy(filepath.Join(fixtures, "examples", "bricsen.policy.yaml")); err != nil {
		t.Fatal(err)
	}
	if in.Lock, err = doc.LoadLock(filepath.Join(fixtures, "examples", "bricsen.lock")); err != nil {
		t.Fatal(err)
	}
	if in.Index, err = doc.LoadIndex(filepath.Join(fixtures, "index")); err != nil {
		t.Fatal(err)
	}
	// The claims hold. What remains is that no build signed the example
	// manifest, which says nothing about the attestation.
	if findings := gate.Evaluate(in); len(findings) != 1 || findings[0].Code != "origin-not-shown" {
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
	// It says which commit it was built from, and is attested to by digest all the same.
	r.Artifact = doc.Artifact{Type: "oci-image", Ref: "ghcr.io/example/proxy", Commit: strings.Repeat("1", 40), Digest: "sha256:" + hex}
	body, err := Statement(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"sha256": "`+hex+`"`) || !strings.Contains(string(body), `"name": "ghcr.io/example/proxy"`) ||
		strings.Contains(string(body), "gitCommit") {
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

type fakeCA struct{}

func (fakeCA) GetCertificate(context.Context, sign.Keypair, *sign.CertificateProviderOptions) ([]byte, error) {
	return []byte("not a real certificate"), nil
}

// fakeLog takes an entry or refuses it, and counts what it was asked.
type fakeLog struct {
	fail  bool
	calls *int
}

func (l fakeLog) GetTransparencyLogEntry(_ context.Context, _ []byte, b *protobundle.Bundle) error {
	*l.calls++
	if l.fail {
		return errors.New("the log is down")
	}
	b.VerificationMaterial.TlogEntries = append(b.VerificationMaterial.TlogEntries, &rekor.TransparencyLogEntry{LogIndex: int64(*l.calls)})
	return nil
}

// A log entry is public and permanent. Whatever fails after a log has taken
// the signature, the bundle that proves the entry must come back.
func TestALoggedSignatureIsNeverLost(t *testing.T) {
	sign1 := func(logs ...bool) ([]byte, error, int) {
		calls := 0
		opts := sign.BundleOptions{Context: context.Background(), CertificateProvider: fakeCA{}}
		for _, fail := range logs {
			opts.TransparencyLogs = append(opts.TransparencyLogs, fakeLog{fail, &calls})
		}
		raw, _, err := signWith([]byte(`{"_type":"https://in-toto.io/Statement/v1"}`), opts, nil)
		return raw, err, calls
	}

	raw, err, calls := sign1(true)
	if raw != nil || err == nil || calls != 1 {
		t.Errorf("the only log refused: %d bytes, %v, %d calls", len(raw), err, calls)
	}
	raw, err, calls = sign1(false, true)
	if raw == nil || err == nil || calls != 2 || !strings.Contains(err.Error(), "was logged") {
		t.Fatalf("the second log refused after the first took it: %d bytes, %v, %d calls", len(raw), err, calls)
	}
	if !strings.Contains(string(raw), "tlogEntries") || !strings.Contains(string(raw), "dsseEnvelope") {
		t.Errorf("the kept bundle lacks its log entry or its signature:\n%s", raw)
	}
	// Both logs took it, and the bundle then fails the check on reading it
	// back, here because its certificate is not one. It is still returned.
	raw, err, calls = sign1(false, false)
	if raw == nil || err == nil || calls != 2 {
		t.Errorf("logged, then failed the check: %d bytes, %v, %d calls", len(raw), err, calls)
	}
}

// A log from version 2 on does not date its entries, so signing with one and
// no timestamp authority would log a signature that nothing can verify.
func TestSigningNeedsADateBeforeItLogs(t *testing.T) {
	now := time.Now()
	service := func(url string, version uint32) root.Service {
		return root.Service{URL: url, MajorAPIVersion: version, ValidityPeriodStart: now.Add(-time.Hour)}
	}
	any := root.ServiceConfiguration{Selector: prototrustroot.ServiceSelector_ANY}
	config := func(log uint32, stamps ...root.Service) *root.SigningConfig {
		c, err := root.NewSigningConfig(root.SigningConfigMediaType02,
			[]root.Service{service("https://ca.example", 1)}, nil,
			[]root.Service{service("https://log.example", log)}, any, stamps, any)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	stamp := service("https://time.example", 1)
	expired := stamp
	expired.ValidityPeriodEnd = now.Add(-time.Minute)

	if _, err := services(config(2), now); err == nil || !strings.Contains(err.Error(), "timestamp authority") {
		t.Errorf("a version 2 log and no timestamp authority: %v", err)
	}
	if _, err := services(config(2, expired), now); err == nil {
		t.Error("a version 2 log and an expired timestamp authority was accepted")
	}
	if opts, err := services(config(2, stamp), now); err != nil || len(opts.TimestampAuthorities) != 1 || len(opts.TransparencyLogs) != 1 {
		t.Errorf("a version 2 log with a timestamp authority: %v", err)
	}
	if opts, err := services(config(1), now); err != nil || len(opts.TimestampAuthorities) != 0 {
		t.Errorf("a version 1 log dates its own entries and needs none: %v", err)
	}
}

// An archive has a url and a digest and nothing else to be named by.
func TestAnArchiveIsNamedByItsURL(t *testing.T) {
	r := request(t)
	hex := strings.Repeat("cd", 32)
	r.Artifact = doc.Artifact{Type: "archive", URL: "https://example.com/proxy-1.0.0.tar.gz", Digest: "sha256:" + hex}
	body, err := Statement(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"sha256": "`+hex+`"`) ||
		!strings.Contains(string(body), `"name": "https://example.com/proxy-1.0.0.tar.gz"`) {
		t.Errorf("statement = %s", body)
	}
}

// The manifest schema asks a digest-pinned artifact for nothing but its digest.
func TestAnUnnamedArtifactIsNamedByItsDigest(t *testing.T) {
	r := request(t)
	digest := "sha256:" + strings.Repeat("ef", 32)
	r.Artifact = doc.Artifact{Type: "crate", Digest: digest}
	body, err := Statement(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"name": "`+digest+`"`) {
		t.Errorf("statement = %s", body)
	}
}

// The identity token is sent to the certificate authority, so one that is
// not reached over https is refused, at the start and after a redirect.
func TestTheIdentityTokenOnlyGoesOverHTTPS(t *testing.T) {
	now := time.Now()
	any := root.ServiceConfiguration{Selector: prototrustroot.ServiceSelector_ANY}
	service := func(url string) root.Service {
		return root.Service{URL: url, MajorAPIVersion: 1, ValidityPeriodStart: now.Add(-time.Hour)}
	}
	config, err := root.NewSigningConfig(root.SigningConfigMediaType02,
		[]root.Service{service("http://ca.example")}, nil,
		[]root.Service{service("https://log.example")}, any, nil, any)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := services(config, now); err == nil || !strings.Contains(err.Error(), "https") {
		t.Errorf("a certificate authority without https: %v", err)
	}

	if _, guarded := certificateAuthority("https://ca.example").Transport.(encryptedOnly); !guarded {
		t.Error("the certificate authority is reached without the https guard")
	}

	sent := 0
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { sent++ }))
	defer server.Close()
	request, err := http.NewRequest(http.MethodPost, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (encryptedOnly{http.DefaultTransport}).RoundTrip(request); err == nil || sent != 0 {
		t.Errorf("a request to an http address: %v, %d sent", err, sent)
	}
}

// The guard has to be on the provider that services hands back, not only on
// a helper. Here a certificate authority reached over https answers with a
// redirect, first to an http address and then to an https one. The token
// must never reach the first, and does reach the second.
func TestTheSigningClientDoesNotFollowARedirectToHTTP(t *testing.T) {
	plainHits, secureHits := 0, 0
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { plainHits++ }))
	defer plain.Close()
	target := ""
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/landed" {
			secureHits++
			return
		}
		http.Redirect(w, r, target, http.StatusTemporaryRedirect)
	}))
	defer secure.Close()
	old := transport
	transport = secure.Client().Transport
	defer func() { transport = old }()

	now := time.Now()
	any := root.ServiceConfiguration{Selector: prototrustroot.ServiceSelector_ANY}
	service := func(url string) root.Service {
		return root.Service{URL: url, MajorAPIVersion: 1, ValidityPeriodStart: now.Add(-time.Hour)}
	}
	config, err := root.NewSigningConfig(root.SigningConfigMediaType02,
		[]root.Service{service(secure.URL)}, nil,
		[]root.Service{service("https://log.example")}, any, nil, any)
	if err != nil {
		t.Fatal(err)
	}
	opts, err := services(config, now)
	if err != nil {
		t.Fatal(err)
	}
	keypair, err := sign.NewEphemeralKeypair(nil)
	if err != nil {
		t.Fatal(err)
	}
	token := "e30." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"someone"}`)) + ".sig"
	ask := func() error {
		_, err := opts.CertificateProvider.GetCertificate(context.Background(), keypair, &sign.CertificateProviderOptions{IDToken: token})
		return err
	}

	target = plain.URL + "/landed"
	if err := ask(); err == nil || !strings.Contains(err.Error(), "not an https address") || plainHits != 0 {
		t.Errorf("a redirect to http: %v, and %d request(s) reached it", err, plainHits)
	}
	target = secure.URL + "/landed"
	_ = ask() // The answer is not a certificate; only where the request went matters.
	if secureHits == 0 {
		t.Error("a redirect to https was not followed, so the test above proves nothing")
	}
}

// A word on the block as a whole needs no claim. Signed, it reads back as
// written, and the gate takes it as a withdrawal from an attestor the
// example policy trusts.
func TestAWithdrawalSurvivesSigningAndVerifying(t *testing.T) {
	r := request(t)
	r.Claims, r.Evidence, r.Expires = nil, nil, ""
	r.Withdrawal = &Block{Verdict: "withdrawn", Reason: "it reads past the end of its input", See: "https://example.com/advisory/1"}
	body, err := Statement(r)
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
	if b := got.Predicate.Block; b == nil || b.Verdict != "withdrawn" || b.Reason != r.Withdrawal.Reason || b.See != r.Withdrawal.See ||
		len(got.Predicate.Claims) != 0 {
		t.Fatalf("read back %+v", got.Predicate)
	}
	in := &gate.Input{Today: "2027-01-15", Attestations: []doc.Attestation{*got}}
	if in.Policy, _, err = doc.LoadPolicy(filepath.Join(fixtures, "examples", "bricsen.policy.yaml")); err != nil {
		t.Fatal(err)
	}
	if w := gate.Withdrawn(in, r.Block); w == nil || w.By != "registry-curator" {
		t.Errorf("the gate reads %+v", w)
	}

	valid := *r.Withdrawal
	for name, change := range map[string]func(*Block){
		"a withdrawal with no reason": func(b *Block) { b.Reason = "" },
		"a verdict of its own":        func(b *Block) { b.Verdict = "paused" },
		"a see that is not a URL":     func(b *Block) { b.See = "ask me" },
	} {
		bad := valid
		change(&bad)
		r.Withdrawal = &bad
		if _, err := Statement(r); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	r.Withdrawal = &Block{Verdict: "restored"}
	if _, err := Statement(r); err != nil {
		t.Errorf("restoring needs no reason: %v", err)
	}
}
