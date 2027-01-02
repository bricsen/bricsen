package resolve

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"github.com/bricsen/bricsen/internal/doc"
	"github.com/bricsen/bricsen/internal/gate"
)

const (
	parse = "serialization.json.parse"
	ijson = "serialization.json.ijson-check"
	yaml  = "serialization.yaml.parse"
)

func block(name, version, maturity, stated string, capabilities ...string) doc.IndexedManifest {
	var m doc.IndexedManifest
	m.Block.Name, m.Block.Version, m.Block.Maturity, m.Block.Kind = name, version, maturity, "library"
	m.Block.Capabilities = capabilities
	m.Block.Languages = []string{"rust"}
	m.Block.Deployment.Targets = []string{"container", "microvm"}
	m.Digest = "sha256:" + name + "-" + version
	m.Source.Repo = "https://example.com/" + name
	m.Artifacts = []doc.Artifact{{Type: "git", Repo: "https://example.com/" + name, Commit: name + "-" + version}}
	m.Claims = append(m.Claims, doc.Claim{ID: "main", Evidence: stated})
	return m
}

func word(m doc.IndexedManifest, signer, verdict, level, basis, expires string) doc.Attestation {
	var a doc.Attestation
	a.Signer.Identity = signer
	a.Subject = m.Artifacts[0]
	a.Source = "sha256:file-" + m.Block.Name + "-" + signer + "-" + verdict
	a.Predicate.ManifestDigest = m.Digest
	a.Predicate.Role, a.Predicate.Basis = "re-runner", basis
	a.Predicate.Issued, a.Predicate.Expires = "2027-01-01", expires
	a.Predicate.Claims = append(a.Predicate.Claims, struct {
		ID      string `json:"id"`
		Verdict string `json:"verdict"`
		Level   string `json:"level"`
	}{"main", verdict, level})
	return a
}

// fixture is a small index in which every line of the order decides something.
//
//	alpha    proven, backed first-hand until 2027-06-30
//	beta     two versions, proven only by its publisher's word
//	gamma    audited, backed by a recorded report
//	delta    as alpha, but a pre-release
//	epsilon  as alpha, with one capability more
//	old      as alpha, but deprecated
//	zeta     backed, and disputed by another trusted attestor
//	yamlish  the only YAML parser, written in Go, backed by nobody
func fixture(trust string, prefer ...string) *gate.Input {
	alpha := block("alpha", "1.0.0", "released", "proven", parse)
	beta10 := block("beta", "1.0.0", "released", "proven", parse)
	beta11 := block("beta", "1.1.0", "released", "proven", parse)
	gamma := block("gamma", "2.0.0", "released", "audited", parse)
	delta := block("delta", "1.0.0", "pre-release", "proven", parse)
	epsilon := block("epsilon", "1.0.0", "released", "proven", parse, ijson)
	old := block("old", "1.0.0", "deprecated", "proven", parse)
	zeta := block("zeta", "1.0.0", "released", "proven", parse)
	yamlish := block("yamlish", "1.0.0", "released", "tested", yaml)
	yamlish.Block.Languages = []string{"go"}

	p := &doc.Policy{Trust: trust, Prefer: prefer}
	p.Attestors = []doc.Attestor{
		{ID: "curator", Identity: "curator", Levels: []string{"proven", "audited", "fuzzed", "tested"}},
		{ID: "auditor", Identity: "auditor", Levels: []string{"audited"}},
	}
	p.Require = append(p.Require, struct {
		Capability  string `json:"capability"`
		MinEvidence string `json:"min_evidence"`
		Basis       string `json:"basis"`
	}{"serialization.*", "fuzzed", ""})

	return shown(&gate.Input{
		Policy: p,
		Today:  "2027-02-01",
		Index:  []doc.IndexedManifest{alpha, beta10, beta11, gamma, delta, epsilon, old, zeta, yamlish},
		Attestations: []doc.Attestation{
			word(alpha, "curator", "confirmed", "proven", "first-hand", "2027-06-30"),
			word(gamma, "auditor", "confirmed", "audited", "recorded", ""),
			word(delta, "curator", "confirmed", "proven", "first-hand", ""),
			word(epsilon, "curator", "confirmed", "proven", "first-hand", ""),
			word(old, "curator", "confirmed", "proven", "first-hand", ""),
			word(zeta, "curator", "confirmed", "proven", "first-hand", ""),
			word(zeta, "auditor", "disputed", "", "first-hand", ""),
			// Signed by someone the policy does not trust, so it changes nothing.
			word(beta11, "stranger", "confirmed", "proven", "first-hand", ""),
		},
	})
}

// built is what shows where a block's files came from: a statement, signed
// by a build of the block's own repository, that covers its manifest.
func built(m *doc.IndexedManifest) doc.Provenance {
	var p doc.Provenance
	p.Builder.Identity = m.Source.Repo + "/.github/workflows/release.yml@refs/heads/main"
	p.Repo, p.Files, p.Source = m.Source.Repo, []string{m.Digest}, "sha256:built-"+m.Block.Name+"-"+m.Block.Version
	return p
}

// shown gives every block in the index what shows its origin, so that a
// test about something else is not decided by it.
func shown(in *gate.Input) *gate.Input {
	in.Provenance = nil
	for i := range in.Index {
		in.Provenance = append(in.Provenance, built(&in.Index[i]))
	}
	return in
}

func refs(r Result) (ranked, excluded []string) {
	for i := range r.Ranked {
		ranked = append(ranked, r.Ranked[i].Ref())
	}
	for _, e := range r.Excluded {
		excluded = append(excluded, e.Ref)
	}
	return
}

// The cases of spec/selection.md. Each expected order is fixed: another
// implementation of the rule must give exactly these answers.
var cases = []struct {
	name     string
	trust    string
	prefer   []string
	today    string
	request  doc.Request
	ranked   []string
	excluded []string
}{
	{
		name: "the order under trusted-preferred", trust: "trusted-preferred",
		request: doc.Request{Capabilities: []string{parse}},
		// Meets the policy first. Then, all backed at proven first-hand: the
		// released ones before the pre-release, the exact fit before the block
		// with a capability to spare. gamma is backed lower. Then those that do
		// not meet the policy: by name, and the newer beta first.
		ranked:   []string{"alpha@1.0.0", "epsilon@1.0.0", "delta@1.0.0", "gamma@2.0.0", "beta@1.1.0", "beta@1.0.0", "zeta@1.0.0"},
		excluded: []string{"old@1.0.0"},
	},
	{
		name: "open orders the same way", trust: "open",
		request:  doc.Request{Capabilities: []string{parse}},
		ranked:   []string{"alpha@1.0.0", "epsilon@1.0.0", "delta@1.0.0", "gamma@2.0.0", "beta@1.1.0", "beta@1.0.0", "zeta@1.0.0"},
		excluded: []string{"old@1.0.0"},
	},
	{
		name: "trusted-only leaves out what it cannot stand behind", trust: "trusted-only",
		request:  doc.Request{Capabilities: []string{parse}},
		ranked:   []string{"alpha@1.0.0", "epsilon@1.0.0", "delta@1.0.0", "gamma@2.0.0"},
		excluded: []string{"beta@1.0.0", "beta@1.1.0", "old@1.0.0", "zeta@1.0.0"},
	},
	{
		name: "preferred blocks come first, in the policy's order", trust: "trusted-preferred",
		prefer:   []string{"gamma", "delta"},
		request:  doc.Request{Capabilities: []string{parse}},
		ranked:   []string{"gamma@2.0.0", "delta@1.0.0", "alpha@1.0.0", "epsilon@1.0.0", "beta@1.1.0", "beta@1.0.0", "zeta@1.0.0"},
		excluded: []string{"old@1.0.0"},
	},
	{
		name: "a preference does not lift a block over one that meets the policy", trust: "trusted-preferred",
		prefer:   []string{"zeta"},
		request:  doc.Request{Capabilities: []string{parse}},
		ranked:   []string{"alpha@1.0.0", "epsilon@1.0.0", "delta@1.0.0", "gamma@2.0.0", "zeta@1.0.0", "beta@1.1.0", "beta@1.0.0"},
		excluded: []string{"old@1.0.0"},
	},
	{
		name: "a preference cannot bring back a block trusted-only leaves out", trust: "trusted-only",
		prefer:   []string{"beta", "old"},
		request:  doc.Request{Capabilities: []string{parse}},
		ranked:   []string{"alpha@1.0.0", "epsilon@1.0.0", "delta@1.0.0", "gamma@2.0.0"},
		excluded: []string{"beta@1.0.0", "beta@1.1.0", "old@1.0.0", "zeta@1.0.0"},
	},
	{
		name: "after an attestation expires the block falls back", trust: "trusted-preferred", today: "2027-07-01",
		request:  doc.Request{Capabilities: []string{parse}},
		ranked:   []string{"epsilon@1.0.0", "delta@1.0.0", "gamma@2.0.0", "alpha@1.0.0", "beta@1.1.0", "beta@1.0.0", "zeta@1.0.0"},
		excluded: []string{"old@1.0.0"},
	},
	{
		name: "one block must have every capability asked for", trust: "trusted-preferred",
		request: doc.Request{Capabilities: []string{parse, ijson}},
		ranked:  []string{"epsilon@1.0.0"},
	},
	{
		name: "a language no block offers", trust: "trusted-preferred",
		request: doc.Request{Capabilities: []string{parse}, Languages: []string{"go"}},
	},
	{
		name: "any one of the languages will do", trust: "trusted-only",
		request:  doc.Request{Capabilities: []string{parse, ijson}, Languages: []string{"go", "rust"}, Targets: []string{"microvm"}, Kind: "library"},
		ranked:   []string{"epsilon@1.0.0"},
		excluded: nil,
	},
	{
		name: "another kind of block", trust: "trusted-preferred",
		request: doc.Request{Capabilities: []string{parse}, Kind: "container"},
	},
	{
		name: "the best there is, though it does not meet the policy", trust: "trusted-preferred",
		request: doc.Request{Capabilities: []string{yaml}},
		ranked:  []string{"yamlish@1.0.0"},
	},
	{
		name: "under trusted-only the same request gets nothing", trust: "trusted-only",
		request:  doc.Request{Capabilities: []string{yaml}},
		excluded: []string{"yamlish@1.0.0"},
	},
}

func TestTheRuleGivesTheFixedAnswers(t *testing.T) {
	for _, c := range cases {
		in := fixture(c.trust, c.prefer...)
		if c.today != "" {
			in.Today = c.today
		}
		ranked, excluded := refs(Select(in, c.request))
		if !reflect.DeepEqual(ranked, c.ranked) {
			t.Errorf("%s:\n got  %v\n want %v", c.name, ranked, c.ranked)
		}
		if !reflect.DeepEqual(excluded, c.excluded) {
			t.Errorf("%s: excluded\n got  %v\n want %v", c.name, excluded, c.excluded)
		}
	}
}

// The answer must not depend on the order in which the index and the
// attestations happen to be read.
func TestTheOrderOfTheInputChangesNothing(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for _, c := range cases {
		for round := 0; round < 200; round++ {
			in := fixture(c.trust, c.prefer...)
			if c.today != "" {
				in.Today = c.today
			}
			rng.Shuffle(len(in.Index), func(i, j int) { in.Index[i], in.Index[j] = in.Index[j], in.Index[i] })
			rng.Shuffle(len(in.Attestations), func(i, j int) {
				in.Attestations[i], in.Attestations[j] = in.Attestations[j], in.Attestations[i]
			})
			rng.Shuffle(len(in.Provenance), func(i, j int) {
				in.Provenance[i], in.Provenance[j] = in.Provenance[j], in.Provenance[i]
			})
			ranked, excluded := refs(Select(in, c.request))
			if !reflect.DeepEqual(ranked, c.ranked) || !reflect.DeepEqual(excluded, c.excluded) {
				t.Fatalf("%s, shuffle %d: got %v and %v", c.name, round, ranked, excluded)
			}
		}
	}
}

// without takes away what shows one block's origin.
func without(in *gate.Input, name string) *gate.Input {
	var kept []doc.Provenance
	for _, p := range in.Provenance {
		if !strings.Contains(p.Source, "built-"+name+"-") {
			kept = append(kept, p)
		}
	}
	in.Provenance = kept
	return in
}

// verify fails a block under trusted-only when nothing signed shows where
// its files came from. So the rule does not choose such a block there: it
// takes the next one that can pass, and says why the first was left out.
func TestTrustedOnlyDoesNotChooseABlockWhoseOriginIsNotShown(t *testing.T) {
	req := doc.Request{Capabilities: []string{parse}}
	res := Select(without(fixture("trusted-only"), "alpha"), req)
	ranked, excluded := refs(res)
	if want := []string{"epsilon@1.0.0", "delta@1.0.0", "gamma@2.0.0"}; !reflect.DeepEqual(ranked, want) {
		t.Errorf("ranked %v, want %v", ranked, want)
	}
	if want := []string{"alpha@1.0.0", "beta@1.0.0", "beta@1.1.0", "old@1.0.0", "zeta@1.0.0"}; !reflect.DeepEqual(excluded, want) {
		t.Errorf("excluded %v, want %v", excluded, want)
	}
	for _, e := range res.Excluded {
		if e.Ref == "alpha@1.0.0" && !strings.Contains(e.Why, "nothing signed shows that its files came from its publisher's repository") {
			t.Errorf("alpha was left out for another reason: %s", e.Why)
		}
		// A block left out for what it is worth keeps that reason.
		if e.Ref == "beta@1.1.0" && strings.Contains(e.Why, "nothing signed") {
			t.Errorf("beta: %s", e.Why)
		}
	}

	// A statement signed by another repository's build shows nothing.
	in := fixture("trusted-only")
	for i := range in.Provenance {
		if strings.Contains(in.Provenance[i].Source, "built-alpha-") {
			in.Provenance[i].Repo = "https://example.com/someone-else"
		}
	}
	res = Select(in, req)
	if c := res.Chosen(); c == nil || c.Ref() != "epsilon@1.0.0" {
		t.Errorf("with alpha signed by a stranger's build, chosen = %v", c)
	}

	// When no block's origin is shown, nothing is chosen.
	in = fixture("trusted-only")
	in.Provenance = nil
	if res := Select(in, req); res.Chosen() != nil || len(res.Excluded) != 8 {
		t.Errorf("with no origin shown: ranked %d, excluded %d", len(res.Ranked), len(res.Excluded))
	}
}

// Under the other two levels verify only warns, so the choice is as before.
func TestOriginDoesNotChangeTheChoiceUnderTheOtherLevels(t *testing.T) {
	req := doc.Request{Capabilities: []string{parse}}
	for _, trust := range []string{"trusted-preferred", "open"} {
		with, _ := refs(Select(fixture(trust), req))
		in := fixture(trust)
		in.Provenance = nil
		none, _ := refs(Select(in, req))
		if !reflect.DeepEqual(with, none) || none[0] != "alpha@1.0.0" {
			t.Errorf("%s: %v with origins shown, %v without", trust, with, none)
		}
	}
}

// A lockfile entry says which version of the rule chose it, and is replayed
// by that version. So a change to the rule does not turn an entry that was
// right into a mismatch, and an entry cannot claim a rule that excuses it.
func TestAChoiceIsReplayedByTheRuleThatMadeIt(t *testing.T) {
	req := doc.Request{Capabilities: []string{parse}}
	sel := func(rule int) *doc.Selection {
		return &doc.Selection{Request: req, Rule: rule, Index: "now", Date: "2027-02-01"}
	}
	overriding := func(rule int, insteadOf string) *doc.Selection {
		s := sel(rule)
		s.Override = override(insteadOf, "we already run it")
		return s
	}
	// alpha's origin is not shown. The first rule chose it all the same,
	// and the rule as it stands chooses epsilon.
	cases := []struct {
		name string
		lock *doc.Lock
		want []string
	}{
		{"an entry from before rules were recorded, as the first rule chose", locked("alpha@1.0.0", sel(0)), nil},
		{"the same, saying so", locked("alpha@1.0.0", sel(1)), nil},
		{"an old override of the first rule's choice still stands", locked("epsilon@1.0.0", overriding(0, "alpha@1.0.0")),
			[]string{"WARN selection-overridden"}},
		{"what the rule chooses now, under the first rule", locked("epsilon@1.0.0", sel(1)), []string{"FAIL selection-mismatch"}},
		{"what the rule chooses now", locked("epsilon@1.0.0", sel(2)), nil},
		{"the first rule's choice, said to be by the rule as it stands", locked("alpha@1.0.0", sel(2)), []string{"FAIL selection-mismatch"}},
		{"an override cannot take it under the rule as it stands", locked("alpha@1.0.0", overriding(2, "epsilon@1.0.0")),
			[]string{"WARN selection-overridden", "FAIL selection-mismatch"}},
		{"a rule this tool does not know", locked("alpha@1.0.0", sel(3)), []string{"FAIL selection-rule-unknown"}},
	}
	for _, c := range cases {
		in := without(fixture("trusted-only"), "alpha")
		in.Lock = c.lock
		findings, _ := Replay(in, "now", "")
		var got []string
		for _, f := range findings {
			got = append(got, string(f.Severity)+" "+f.Code)
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}

	// A rule this tool does not know is refused from any snapshot, and is
	// not counted as replayed.
	in := fixture("trusted-only")
	elsewhere := sel(3)
	elsewhere.Index = "earlier"
	in.Lock = locked("alpha@1.0.0", elsewhere)
	if findings, replayed := Replay(in, "now", ""); len(findings) != 1 || findings[0].Code != "selection-rule-unknown" || replayed != 0 {
		t.Errorf("an unknown rule from another snapshot: %+v, replayed %d", findings, replayed)
	}

	// A new entry records the rule as it stands.
	in = fixture("trusted-only")
	res := Select(in, req)
	if got := Entry(in, res.Chosen(), req, "now")["selection"].(map[string]any)["rule"]; got != Rule {
		t.Errorf("a new entry records rule %v, want %d", got, Rule)
	}
}

// Two runs can have one snapshot and accept different signed files of it,
// when they check them against different trusted roots. What the lockfile
// says was accepted never passes a choice. It only explains a mismatch.
func TestAMismatchSaysWhenTheSignedFilesWereReadDifferently(t *testing.T) {
	req := doc.Request{Capabilities: []string{parse}}
	then, here := Accepted([]string{"sha256:a", "sha256:b"}), Accepted([]string{"sha256:b"})
	if then == here || Accepted([]string{"sha256:b", "sha256:a", "sha256:a"}) != then {
		t.Fatal("Accepted must depend on the set of files alone")
	}
	// One line for each file, each ended by a newline: no file, no text.
	if got, want := Accepted(nil), "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"; got != want {
		t.Errorf("Accepted of no files = %s, want the digest of empty text", got)
	}
	if got, want := Accepted([]string{"sha256:b"}), sha256.Sum256([]byte("accepted sha256:b\n")); got != "sha256:"+hex.EncodeToString(want[:]) {
		t.Errorf("Accepted of one file = %s", got)
	}
	record := func(accepted string) *doc.Selection {
		return &doc.Selection{Request: req, Rule: Rule, Index: "now", Accepted: accepted, Date: "2027-02-01"}
	}
	const said = "do not accept the same signed files"

	// The writer accepted what shows alpha's origin and chose alpha. This
	// run does not, so its rule chooses epsilon: a mismatch, and it says why.
	in := without(fixture("trusted-only"), "alpha")
	in.Lock = locked("alpha@1.0.0", record(then))
	findings, _ := Replay(in, "now", here)
	if len(findings) != 1 || findings[0].Code != "selection-mismatch" || !strings.Contains(findings[0].Message, said) {
		t.Errorf("read differently: %+v", findings)
	}
	// The same mismatch with the files read alike is a plain mismatch.
	in.Lock = locked("alpha@1.0.0", record(here))
	findings, _ = Replay(in, "now", here)
	if len(findings) != 1 || findings[0].Code != "selection-mismatch" || strings.Contains(findings[0].Message, said) {
		t.Errorf("read alike: %+v", findings)
	}
	// When the choice replays, a different reading is nothing to report.
	in.Lock = locked("epsilon@1.0.0", record(then))
	if findings, _ = Replay(in, "now", here); len(findings) != 0 {
		t.Errorf("the choice replays: %+v", findings)
	}
}

func TestWhyABlockDoesNotMeetThePolicy(t *testing.T) {
	res := Select(fixture("trusted-preferred"), doc.Request{Capabilities: []string{parse}})
	why := map[string]string{}
	for i := range res.Ranked {
		c := &res.Ranked[i]
		if c.Meets != (c.Why == "") {
			t.Errorf("%s: meets %v with reason %q", c.Ref(), c.Meets, c.Why)
		}
		why[c.Ref()] = c.Why
	}
	if !strings.Contains(why["beta@1.1.0"], "requires fuzzed") || !strings.Contains(why["zeta@1.0.0"], `"auditor" disputes`) {
		t.Errorf("reasons: %v", why)
	}
	res = Select(fixture("trusted-only"), doc.Request{Capabilities: []string{parse}})
	for _, e := range res.Excluded {
		if e.Why == "" {
			t.Errorf("%s is left out with no reason", e.Ref)
		}
	}
}

func TestNewerVersion(t *testing.T) {
	// Newest first. Each must come before every one after it.
	order := []string{
		"10.0.0", "2.1.0", "2.0.10", "2.0.9", "2.0.0", "2.0.0-rc.1", "2.0.0-beta.11", "2.0.0-beta.2",
		"2.0.0-beta", "2.0.0-alpha.beta", "2.0.0-alpha.1", "2.0.0-alpha", "1.0.0+b", "1.0.0+a", "1.0.0",
		"0.0.0+git.b240538", "v9", "2027.01", "01.0.0",
	}
	for i := range order {
		for j := range order {
			if got := NewerVersion(order[i], order[j]); got != (i < j) {
				t.Errorf("NewerVersion(%q, %q) = %v", order[i], order[j], got)
			}
		}
	}
}

func TestSnapshot(t *testing.T) {
	// printf 'manifest sha256:aa\nmanifest sha256:cc\nsigned-attestation sha256:bb\n' | sha256sum
	const want = "sha256:ca5b5a6148c733feb1f0ae801931f220a1c5d8f2c4a3638451f7fccca1434f49"
	if got := Snapshot([]string{"sha256:cc", "sha256:aa"}, []string{"sha256:bb"}, nil); got != want {
		t.Errorf("got %s", got)
	}
	if got := Snapshot([]string{"sha256:aa", "sha256:cc", "sha256:aa"}, []string{"sha256:bb", "sha256:bb"}, nil); got != want {
		t.Errorf("order or repeats changed it: %s", got)
	}
	if Snapshot([]string{"sha256:aa", "sha256:cc"}, nil, nil) == want {
		t.Error("dropping an attestation did not change it")
	}
	if Snapshot([]string{"sha256:aa", "sha256:cc", "sha256:bb"}, nil, nil) == want {
		t.Error("an attestation and a manifest with the same digest are not told apart")
	}
	// The same bytes count when read unsigned and are refused when read as
	// a signed bundle, so how a file was offered has to show.
	unsigned := Snapshot([]string{"sha256:cc", "sha256:aa"}, nil, []string{"sha256:bb"})
	both := Snapshot([]string{"sha256:cc", "sha256:aa"}, []string{"sha256:bb"}, []string{"sha256:bb"})
	if unsigned == want || both == want || both == unsigned {
		t.Error("a signed and an unsigned attestation with the same digest are not told apart")
	}
}

func locked(ref string, sel *doc.Selection) *doc.Lock {
	name, version, _ := strings.Cut(ref, "@")
	return &doc.Lock{Blocks: []doc.LockedBlock{{Name: name, Version: version, Selection: sel}}}
}

func override(insteadOf, reason string) *struct {
	InsteadOf string `json:"instead_of"`
	Reason    string `json:"reason"`
} {
	return &struct {
		InsteadOf string `json:"instead_of"`
		Reason    string `json:"reason"`
	}{insteadOf, reason}
}

func TestReplay(t *testing.T) {
	req := doc.Request{Capabilities: []string{parse}}
	sel := func(index string) *doc.Selection {
		return &doc.Selection{Request: req, Index: index, Date: "2027-02-01"}
	}
	withOverride := func(insteadOf string) *doc.Selection {
		s := sel("now")
		s.Override = override(insteadOf, "we already run delta in production")
		return s
	}
	cases := []struct {
		name     string
		trust    string
		lock     *doc.Lock
		replayed int
		want     []string // severity and code of each finding
	}{
		{"the rule's choice", "trusted-only", locked("alpha@1.0.0", sel("now")), 1, nil},
		{"another block, with no override", "trusted-only", locked("delta@1.0.0", sel("now")), 1, []string{"FAIL selection-mismatch"}},
		{"an honest override", "trusted-only", locked("delta@1.0.0", withOverride("alpha@1.0.0")), 1, []string{"WARN selection-overridden"}},
		{"an override that misstates the rule", "trusted-only", locked("delta@1.0.0", withOverride("gamma@2.0.0")), 1,
			[]string{"WARN selection-overridden", "FAIL selection-mismatch"}},
		{"an override of nothing", "trusted-only", locked("alpha@1.0.0", withOverride("alpha@1.0.0")), 1,
			[]string{"WARN selection-overridden", "FAIL selection-mismatch"}},
		// A choice that cannot be replayed is not taken on the lockfile's
		// word where only what can be trusted is taken.
		{"chosen from another snapshot", "trusted-only", locked("delta@1.0.0", sel("earlier")), 0, []string{"FAIL selection-not-replayed"}},
		{"chosen from another snapshot, under trusted-preferred", "trusted-preferred", locked("delta@1.0.0", sel("earlier")), 0, []string{"WARN selection-not-replayed"}},
		{"chosen from another snapshot, under open", "open", locked("delta@1.0.0", sel("earlier")), 0, []string{"WARN selection-not-replayed"}},
		{"no record under trusted-only", "trusted-only", locked("alpha@1.0.0", nil), 0, []string{"FAIL no-selection-record"}},
		{"no record", "trusted-preferred", locked("alpha@1.0.0", nil), 0, []string{"WARN no-selection-record"}},
		{"no record under open", "open", locked("alpha@1.0.0", nil), 0, []string{"WARN no-selection-record"}},
	}
	for _, c := range cases {
		in := fixture(c.trust)
		in.Lock = c.lock
		// The replay uses the day of the record, not today: by now alpha's
		// attestation has expired, and the choice made in February still holds.
		in.Today = "2027-12-01"
		findings, replayed := Replay(in, "now", "")
		var got []string
		for _, f := range findings {
			got = append(got, string(f.Severity)+" "+f.Code)
		}
		if !reflect.DeepEqual(got, c.want) || replayed != c.replayed {
			t.Errorf("%s: got %v (replayed %d), want %v (replayed %d)", c.name, got, replayed, c.want, c.replayed)
		}
	}
}

func TestEntryReliesOnTheClaimsThatEarnedThePlace(t *testing.T) {
	in := fixture("trusted-preferred")
	req := doc.Request{Capabilities: []string{parse}}
	res := Select(in, req)
	entry := Entry(in, res.Chosen(), req, "sha256:snapshot")
	relied := entry["relied_on"].([]any)
	if entry["name"] != "alpha" || len(relied) != 1 {
		t.Fatalf("entry = %v", entry)
	}
	claim := relied[0].(map[string]any)
	if claim["claim"] != "main" || claim["effective_level"] != "proven" ||
		!reflect.DeepEqual(claim["attestations"], []any{"sha256:file-alpha-curator-confirmed"}) {
		t.Errorf("relied on %v", claim)
	}
	sel := entry["selection"].(map[string]any)
	if sel["index"] != "sha256:snapshot" || sel["date"] != "2027-02-01" {
		t.Errorf("selection = %v", sel)
	}
}

// A block can earn its best level and its best first-hand level from
// different claims. The entry has to rely on both, or verify cannot find the
// first-hand level the policy asked for.
func TestEntryKeepsTheClaimThatMeetsAFirstHandRule(t *testing.T) {
	in := fixture("trusted-only")
	in.Policy.Require[0].Basis = "first-hand"
	two := block("two", "1.0.0", "released", "audited", parse)
	two.Claims = append(two.Claims, two.Claims[0], two.Claims[0])
	two.Claims[1].ID, two.Claims[1].Evidence = "fuzz", "fuzzed"
	two.Claims[2].ID, two.Claims[2].Evidence = "spare", "tested"
	report := word(two, "auditor", "confirmed", "audited", "recorded", "")
	run := word(two, "curator", "confirmed", "fuzzed", "first-hand", "")
	run.Predicate.Claims[0].ID = "fuzz"
	run.Source += "-fuzz"
	in.Index = []doc.IndexedManifest{two}
	shown(in)
	in.Attestations = []doc.Attestation{report, run}

	req := doc.Request{Capabilities: []string{parse}}
	res := Select(in, req)
	chosen := res.Chosen()
	if chosen == nil || chosen.Trusted != "audited" || chosen.FirstHand != "fuzzed" {
		t.Fatalf("chosen = %+v", chosen)
	}
	raw, err := json.Marshal(Entry(in, chosen, req, "sha256:snapshot"))
	if err != nil {
		t.Fatal(err)
	}
	var entry doc.LockedBlock
	if err := json.Unmarshal(raw, &entry); err != nil {
		t.Fatal(err)
	}
	var claims []string
	for _, r := range entry.ReliedOn {
		claims = append(claims, r.Claim+" "+r.EffectiveLevel)
	}
	if want := []string{"main audited", "fuzz fuzzed"}; !reflect.DeepEqual(claims, want) {
		t.Errorf("relied on %v, want %v", claims, want)
	}
	in.Lock = &doc.Lock{Blocks: []doc.LockedBlock{entry}}
	for _, f := range gate.Evaluate(in) {
		if f.Code == "below-minimum" {
			t.Errorf("verify refuses the entry resolve wrote: %s", f.Message)
		}
	}
}

// An override may only take a block the request could have been given.
func TestReplayRefusesAnOverrideOfABlockThatCannotBeChosen(t *testing.T) {
	for _, ref := range []string{"old@1.0.0", "yamlish@1.0.0", "nobody@1.0.0"} {
		in := fixture("trusted-preferred")
		sel := &doc.Selection{Request: doc.Request{Capabilities: []string{parse}}, Index: "now", Date: "2027-02-01"}
		sel.Override = override("alpha@1.0.0", "we like it")
		in.Lock = locked(ref, sel)
		findings, _ := Replay(in, "now", "")
		var got []string
		for _, f := range findings {
			got = append(got, string(f.Severity)+" "+f.Code)
		}
		if want := []string{"WARN selection-overridden", "FAIL selection-mismatch"}; !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %v, want %v", ref, got, want)
		}
	}
}

func TestOnlySemanticVersionsCountAsSemantic(t *testing.T) {
	for _, v := range []string{"1.0.0", "1.0.0-rc.1", "1.0.0-0", "1.0.0-x-y.0a", "1.0.0+001", "1.0.0-a+b.c",
		"99999999999999999999999.0.0"} {
		if _, _, ok := semver(v); !ok {
			t.Errorf("%q was refused", v)
		}
	}
	for _, v := range []string{"2.0.0-01", "2.0.0-rc..1", "2.0.0-", "2.0.0-rc_1", "2.0.0+", "2.0.0+a..b", "2.0.0+a_b",
		"02.0.0", "2.0", "2.0.0.0", "v2.0.0", "2.0.x"} {
		if _, _, ok := semver(v); ok {
			t.Errorf("%q was accepted", v)
		}
	}
}

func TestVersionNumbersOfAnySizeCompare(t *testing.T) {
	// Newest first. The numbers are past what 64 bits hold.
	order := []string{
		"100000000000000000000.0.0", "99999999999999999999.0.0", "18446744073709551616.0.0", "18446744073709551615.0.0",
		"1.0.0-rc.100000000000000000000", "1.0.0-rc.99999999999999999999", "1.0.0-rc.5",
	}
	for i := range order {
		for j := range order {
			if got := NewerVersion(order[i], order[j]); got != (i < j) {
				t.Errorf("NewerVersion(%q, %q) = %v", order[i], order[j], got)
			}
		}
	}
}

// The attestations an entry names are the ones its level rests on. A
// confirmation that its attestor later withdrew, and one made at a level the
// policy does not trust its attestor for, back nothing.
func TestEntryNamesOnlyTheAttestationsThatStillCount(t *testing.T) {
	in := fixture("trusted-only")
	in.Policy.Attestors = append(in.Policy.Attestors,
		doc.Attestor{ID: "fuzzer", Identity: "fuzzer", Levels: []string{"fuzzed"}})
	two := block("two", "1.0.0", "released", "audited", parse)
	stands := word(two, "auditor", "confirmed", "audited", "recorded", "")
	earlier := word(two, "curator", "confirmed", "audited", "first-hand", "")
	withdrawn := word(two, "curator", "withdrawn", "", "first-hand", "")
	withdrawn.Predicate.Issued = "2027-01-15"
	tooHigh := word(two, "fuzzer", "confirmed", "audited", "first-hand", "")
	in.Index = []doc.IndexedManifest{two}
	shown(in)
	in.Attestations = []doc.Attestation{earlier, tooHigh, stands, withdrawn}

	req := doc.Request{Capabilities: []string{parse}}
	res := Select(in, req)
	chosen := res.Chosen()
	if chosen == nil || chosen.Trusted != "audited" {
		t.Fatalf("chosen = %+v", chosen)
	}
	relied := Entry(in, chosen, req, "sha256:snapshot")["relied_on"].([]any)
	if len(relied) != 1 {
		t.Fatalf("relied on %v", relied)
	}
	got := relied[0].(map[string]any)["attestations"]
	if !reflect.DeepEqual(got, []any{stands.Source}) {
		t.Errorf("backing = %v, want only %s", got, stands.Source)
	}
}

// claimWord is a trusted attestor's confirmation of one named claim.
func claimWord(m doc.IndexedManifest, claim, level string) doc.Attestation {
	a := word(m, "curator", "confirmed", level, "first-hand", "")
	a.Source += "-" + claim
	a.Predicate.Claims[0].ID = claim
	return a
}

// A proof of one part of what a block does never makes the block proven.
// The block ranks by what is shown for the whole of the capability asked
// for, and the proof of the part only breaks a tie.
func TestAProofOfAPartDoesNotSetTheBlocksLevel(t *testing.T) {
	// partly: fuzzed as a whole, with one function proven.
	// wholly: audited as a whole.
	// plain:  fuzzed as a whole, and nothing more.
	partly := block("partly", "1.0.0", "released", "fuzzed", parse)
	partly.Claims = append(partly.Claims, doc.Claim{ID: "one-function", Evidence: "proven", Extent: "part"})
	wholly := block("wholly", "1.0.0", "released", "audited", parse)
	plain := block("plain", "1.0.0", "released", "fuzzed", parse)
	in := fixture("trusted-only")
	in.Index = []doc.IndexedManifest{plain, partly, wholly}
	shown(in)
	in.Attestations = []doc.Attestation{
		claimWord(partly, "main", "fuzzed"), claimWord(partly, "one-function", "proven"),
		claimWord(wholly, "main", "audited"), claimWord(plain, "main", "fuzzed"),
	}
	res := Select(in, doc.Request{Capabilities: []string{parse}})
	ranked, excluded := refs(res)
	if got := strings.Join(ranked, " "); got != "wholly@1.0.0 partly@1.0.0 plain@1.0.0" || len(excluded) != 0 {
		t.Fatalf("ranked %v, excluded %v", ranked, excluded)
	}
	p := &res.Ranked[1]
	if p.Trusted != "fuzzed" || p.Stated != "fuzzed" || p.Part != "proven" {
		t.Errorf("partly: trusted %s, stated %s, part %s", p.Trusted, p.Stated, p.Part)
	}
	// The entry relies on the claim that earned the place, not on the proof of a part.
	entry := Entry(in, p, doc.Request{Capabilities: []string{parse}}, "sha256:snapshot")
	if relied := entry["relied_on"].([]any); len(relied) != 1 || relied[0].(map[string]any)["claim"] != "main" {
		t.Errorf("relied on %v", relied)
	}

	// Were the proof all the block had, nobody trusted would back the whole
	// of what was asked, and a project that takes only what it trusts would
	// not take the block.
	partly.Claims[0].Evidence = "asserted"
	in.Index = []doc.IndexedManifest{partly}
	shown(in)
	in.Attestations = []doc.Attestation{claimWord(partly, "one-function", "proven")}
	res = Select(in, doc.Request{Capabilities: []string{parse}})
	if len(res.Ranked) != 0 || len(res.Excluded) != 1 || !strings.Contains(res.Excluded[0].Why, "the whole of") {
		t.Errorf("only a part proven: ranked %d, excluded %+v", len(res.Ranked), res.Excluded)
	}
}

// A project that takes blocks nobody it trusts has backed can be given one
// with no claim about the whole of what it asked for. The lockfile entry then
// relies on no claim, and says so with an empty list, as its schema requires.
func TestABlockWithOnlyAPartClaimedReliesOnNothing(t *testing.T) {
	part := block("part", "1.0.0", "released", "proven", parse)
	part.Claims[0].Extent = "part"
	in := fixture("open")
	in.Index = []doc.IndexedManifest{part}
	shown(in)
	req := doc.Request{Capabilities: []string{parse}}
	res := Select(in, req)
	if len(res.Ranked) != 1 || res.Ranked[0].Stated != "asserted" {
		t.Fatalf("ranked %+v, excluded %+v", res.Ranked, res.Excluded)
	}
	entry := Entry(in, &res.Ranked[0], req, "sha256:snapshot")
	raw, err := json.Marshal(entry["relied_on"])
	if err != nil || string(raw) != "[]" {
		t.Errorf("relied_on is written as %s (%v), want an empty list", raw, err)
	}
}

// A claim that names its capabilities counts for those alone, and a block
// is as good for a request as for the capability it covers least well.
func TestABlockIsRankedByTheCapabilityAskedFor(t *testing.T) {
	two := block("two", "1.0.0", "released", "proven", parse, ijson)
	two.Claims[0].Capabilities = []string{ijson}
	two.Claims = append(two.Claims, doc.Claim{ID: "parses", Evidence: "tested", Capabilities: []string{parse}})
	in := fixture("open")
	in.Policy.Require = nil
	in.Index = []doc.IndexedManifest{two}
	shown(in)
	in.Attestations = []doc.Attestation{claimWord(two, "main", "proven"), claimWord(two, "parses", "tested")}
	for name, tc := range map[string]struct {
		capabilities []string
		want         string
		relied       string
	}{
		"the capability its proof is about": {[]string{ijson}, "proven", "main"},
		"the other capability":              {[]string{parse}, "tested", "parses"},
		"both":                              {[]string{parse, ijson}, "tested", "main parses"},
	} {
		req := doc.Request{Capabilities: tc.capabilities}
		res := Select(in, req)
		c := res.Chosen()
		if c == nil || c.Trusted != tc.want || c.Stated != tc.want {
			t.Fatalf("%s: %+v", name, c)
		}
		var relied []string
		for _, r := range Entry(in, c, req, "sha256:snapshot")["relied_on"].([]any) {
			relied = append(relied, r.(map[string]any)["claim"].(string))
		}
		if got := strings.Join(relied, " "); got != tc.relied {
			t.Errorf("%s: relied on %q, want %q", name, got, tc.relied)
		}
	}

	// A rule names a capability, and only a claim about the whole of that
	// capability can meet it. The entry relies on what met the rule, so
	// verify finds the same.
	in.Policy.Require = append(in.Policy.Require, struct {
		Capability  string `json:"capability"`
		MinEvidence string `json:"min_evidence"`
		Basis       string `json:"basis"`
	}{parse, "fuzzed", ""})
	again := Select(in, doc.Request{Capabilities: []string{ijson}})
	c := again.Chosen()
	if c == nil || c.Meets || !strings.Contains(c.Why, "back tested for the whole of "+parse) {
		t.Errorf("a rule on the weaker capability: %+v", c)
	}
	in.Policy.Require[0].MinEvidence = "tested"
	req := doc.Request{Capabilities: []string{ijson}}
	again = Select(in, req)
	c = again.Chosen()
	entry := Entry(in, c, req, "sha256:snapshot")
	if relied := entry["relied_on"].([]any); !c.Meets || len(relied) != 2 {
		t.Errorf("meets %v, relied on %v", c.Meets, relied)
	}
}

// A withdrawn block is never chosen, not even as the best there is, and a
// block whose publisher took a claim back does not meet the policy.
func TestAWithdrawnBlockIsNeverChosen(t *testing.T) {
	req := doc.Request{Capabilities: []string{parse}}
	in := fixture("open")
	before, _ := refs(Select(in, req))
	if before[0] != "alpha@1.0.0" {
		t.Fatalf("the fixture's first choice is %s", before[0])
	}
	say := func(m *doc.IndexedManifest, signer, issuer, verdict string) doc.Attestation {
		var a doc.Attestation
		a.Signer.Identity, a.Signer.Issuer = signer, issuer
		a.Source = "sha256:whole-" + signer + verdict
		a.Predicate.ManifestDigest, a.Predicate.Issued = m.Digest, "2027-01-20"
		a.Predicate.Block = &doc.BlockWord{Name: m.Block.Name, Version: m.Block.Version, Verdict: verdict, Reason: "it corrupts its output"}
		return a
	}
	in.Attestations = append(in.Attestations, say(&in.Index[0], "curator", "", "withdrawn"))
	res := Select(in, req)
	ranked, excluded := refs(res)
	if ranked[0] == "alpha@1.0.0" || !reflect.DeepEqual(ranked, before[1:]) {
		t.Errorf("after the withdrawal:\n got  %v\n want %v", ranked, before[1:])
	}
	why := ""
	for _, e := range res.Excluded {
		if e.Ref == "alpha@1.0.0" {
			why = e.Why
		}
	}
	if why != `attestor "curator" has withdrawn it: it corrupts its output` {
		t.Errorf("excluded %v, and alpha because %q", excluded, why)
	}

	// The publisher's own build takes a claim back. No policy has to trust it.
	in = fixture("open")
	const github = "https://token.actions.githubusercontent.com"
	in.Index[0].Source.Repo = "https://github.com/example/alpha"
	back := word(in.Index[0], "https://github.com/example/alpha/.github/workflows/release.yml@refs/heads/main", "withdrawn", "", "first-hand", "")
	back.Signer.Issuer = github
	back.Predicate.Issued = "2027-01-20"
	in.Attestations = append(in.Attestations, back)
	res = Select(in, req)
	found := false
	for _, c := range res.Ranked {
		if c.Ref() != "alpha@1.0.0" {
			continue
		}
		found = true
		if c.Meets || c.Why != `its publisher has taken back its claim "main"` {
			t.Errorf("alpha after its publisher took the claim back: meets %v, %q", c.Meets, c.Why)
		}
	}
	if !found {
		t.Errorf("a claim taken back lowers a block and does not exclude it: ranked %v", res.Ranked)
	}
	if res.Ranked[0].Ref() == "alpha@1.0.0" {
		t.Error("a block whose claim was taken back is still the first choice")
	}
}
