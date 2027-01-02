package gate

import (
	"strings"
	"testing"

	"github.com/bricsen/bricsen/internal/doc"
)

const (
	today      = "2027-01-15"
	digestM    = "sha256:m"
	digestP    = "sha256:p"
	curator    = "https://example.test/curator"
	publisher  = "https://example.test/publisher"
	stranger   = "https://example.test/stranger"
	claimExact = "parse-exact"
)

var artifact = doc.Artifact{Type: "git", Repo: "https://example.test/repo", Commit: "c0ffee"}

// att builds an attestation about the test artifact and manifest.
func att(signer, basis, issued string, claims ...[3]string) doc.Attestation {
	var a doc.Attestation
	a.Signer.Identity = signer
	a.Subject = artifact
	a.Predicate.ManifestDigest = digestM
	a.Predicate.Basis = basis
	a.Predicate.Issued = issued
	for _, c := range claims {
		a.Predicate.Claims = append(a.Predicate.Claims, struct {
			ID      string `json:"id"`
			Verdict string `json:"verdict"`
			Level   string `json:"level"`
		}{c[0], c[1], c[2]})
	}
	return a
}

// input builds a project that pins one JSON block and relies on one claim at "proven".
func input(trust string, atts ...doc.Attestation) *Input {
	var m doc.IndexedManifest
	m.Block.Name, m.Block.Version = "json", "1.0.0"
	m.Block.Capabilities = []string{"serialization.json.parse"}
	m.Artifacts = []doc.Artifact{artifact}
	m.Digest = digestM
	m.Source.Repo = sourceRepo
	m.Claims = append(m.Claims, doc.Claim{ID: claimExact, Evidence: "proven"})
	m.Limitations = append(m.Limitations, doc.Limitation{ID: "depth-limit"})

	p := &doc.Policy{Trust: trust}
	p.Attestors = []doc.Attestor{
		{ID: "curator", Identity: curator, Levels: []string{"proven", "audited", "fuzzed", "tested"}},
		{ID: "publisher", Identity: publisher, Levels: []string{"fuzzed", "tested"}},
	}

	b := doc.LockedBlock{Name: "json", Version: "1.0.0", Artifact: artifact, ManifestDigest: digestM}
	b.ReliedOn = append(b.ReliedOn, doc.Relied{Claim: claimExact, EffectiveLevel: "proven", Attestations: nil})

	return &Input{
		Policy: p, PolicyDigest: digestP,
		Lock:         &doc.Lock{PolicyDigest: digestP, Blocks: []doc.LockedBlock{b}},
		Index:        []doc.IndexedManifest{m},
		Attestations: atts,
		Provenance:   []doc.Provenance{releaseProvenance()},
		Today:        today,
	}
}

const sourceRepo = "https://github.com/example/json"

// releaseProvenance is the publisher's build saying it made the manifest.
// The artifact is a git commit, which needs no covering.
func releaseProvenance() doc.Provenance {
	p := doc.Provenance{Files: []string{digestM}, Source: "sha256:provenance"}
	p.Builder.Identity = sourceRepo + "/.github/workflows/release.yml@refs/heads/main"
	p.Builder.Issuer = "https://token.actions.githubusercontent.com"
	return p
}

// A block whose files nothing ties to its publisher fails where only what
// can be trusted is taken, and warns elsewhere.
func TestABlockWithNoShownOrigin(t *testing.T) {
	for trust, want := range map[string]Severity{"trusted-only": Fail, "trusted-preferred": Warn, "open": Warn} {
		in := input(trust, att(curator, "first-hand", "2027-01-01", [3]string{claimExact, "confirmed", "proven"}))
		if got := Evaluate(in); len(got) != 0 {
			t.Fatalf("%s, origin shown: %v", trust, got)
		}
		elsewhere := releaseProvenance()
		elsewhere.Builder.Identity = "https://github.com/someone-else/json/.github/workflows/release.yml@refs/heads/main"
		for name, ps := range map[string][]doc.Provenance{"none": nil, "a build of another repository": {elsewhere}} {
			in.Provenance = ps
			got := Evaluate(in)
			if len(got) != 1 || got[0].Code != "origin-not-shown" || got[0].Severity != want {
				t.Errorf("%s, %s: %v, want one %s origin-not-shown", trust, name, got, want)
			}
			if Failed(got) != (want == Fail) {
				t.Errorf("%s, %s: Failed() = %v", trust, name, Failed(got))
			}
		}
	}
}

func level(in *Input) Level {
	return EffectiveLevel(in, &in.Index[0], artifact, claimExact, "proven")
}

func TestEffectiveLevel(t *testing.T) {
	confirmed := func(signer, basis, issued, lvl string) doc.Attestation {
		return att(signer, basis, issued, [3]string{claimExact, "confirmed", lvl})
	}
	expired := confirmed(curator, "first-hand", "2026-01-01", "proven")
	expired.Predicate.Expires = "2027-01-14"
	otherManifest := confirmed(curator, "first-hand", "2027-01-01", "proven")
	otherManifest.Predicate.ManifestDigest = "sha256:other"
	otherArtifact := confirmed(curator, "first-hand", "2027-01-01", "proven")
	otherArtifact.Subject.Commit = "decaf"
	wrongIssuer := confirmed(curator, "first-hand", "2027-01-01", "proven")
	wrongIssuer.Signer.Issuer = "https://example.test/other-issuer"

	cases := []struct {
		name            string
		atts            []doc.Attestation
		pinIssuer       string
		any, first, dis string
	}{
		{name: "no attestations", any: "asserted", first: "asserted"},
		{name: "a trusted first-hand confirmation",
			atts: []doc.Attestation{confirmed(curator, "first-hand", "2027-01-01", "proven")},
			any:  "proven", first: "proven"},
		{name: "a recorded confirmation is not first-hand",
			atts: []doc.Attestation{confirmed(curator, "recorded", "2027-01-01", "audited")},
			any:  "audited", first: "asserted"},
		{name: "an unknown signer does not count",
			atts: []doc.Attestation{confirmed(stranger, "first-hand", "2027-01-01", "proven")},
			any:  "asserted", first: "asserted"},
		{name: "a level the policy does not trust the attestor for does not count",
			atts: []doc.Attestation{confirmed(publisher, "first-hand", "2027-01-01", "proven")},
			any:  "asserted", first: "asserted"},
		{name: "a level the policy does trust the attestor for counts",
			atts: []doc.Attestation{confirmed(publisher, "first-hand", "2027-01-01", "fuzzed")},
			any:  "fuzzed", first: "fuzzed"},
		{name: "the best of two attestors wins",
			atts: []doc.Attestation{
				confirmed(publisher, "first-hand", "2027-01-01", "tested"),
				confirmed(curator, "recorded", "2027-01-01", "audited")},
			any: "audited", first: "tested"},
		{name: "an expired attestation does not count", atts: []doc.Attestation{expired},
			any: "asserted", first: "asserted"},
		{name: "an attestation dated in the future does not count",
			atts: []doc.Attestation{confirmed(curator, "first-hand", "2027-01-16", "proven")},
			any:  "asserted", first: "asserted"},
		{name: "an attestation for another manifest does not count", atts: []doc.Attestation{otherManifest},
			any: "asserted", first: "asserted"},
		{name: "an attestation for another artifact does not count", atts: []doc.Attestation{otherArtifact},
			any: "asserted", first: "asserted"},
		{name: "a pinned issuer must match", atts: []doc.Attestation{wrongIssuer},
			pinIssuer: "https://example.test/issuer", any: "asserted", first: "asserted"},
		{name: "a later withdrawal cancels a confirmation",
			atts: []doc.Attestation{
				confirmed(curator, "first-hand", "2027-01-01", "proven"),
				att(curator, "first-hand", "2027-01-10", [3]string{claimExact, "withdrawn", ""})},
			any: "asserted", first: "asserted"},
		{name: "a later confirmation outlives an earlier withdrawal",
			atts: []doc.Attestation{
				att(curator, "first-hand", "2027-01-01", [3]string{claimExact, "withdrawn", ""}),
				confirmed(curator, "first-hand", "2027-01-10", "proven")},
			any: "proven", first: "proven"},
		{name: "on the same day a withdrawal outweighs a confirmation, in either order",
			atts: []doc.Attestation{
				att(curator, "first-hand", "2027-01-10", [3]string{claimExact, "withdrawn", ""}),
				confirmed(curator, "first-hand", "2027-01-10", "proven")},
			any: "asserted", first: "asserted"},
		{name: "one attestor's withdrawal leaves another's confirmation standing",
			atts: []doc.Attestation{
				confirmed(publisher, "first-hand", "2027-01-01", "fuzzed"),
				att(curator, "first-hand", "2027-01-10", [3]string{claimExact, "withdrawn", ""})},
			any: "fuzzed", first: "fuzzed"},
		{name: "a dispute from a trusted attestor overrides every confirmation",
			atts: []doc.Attestation{
				confirmed(curator, "first-hand", "2027-01-01", "proven"),
				att(publisher, "first-hand", "2027-01-10", [3]string{claimExact, "disputed", ""})},
			any: "asserted", first: "asserted", dis: "publisher"},
		{name: "a dispute from a stranger changes nothing",
			atts: []doc.Attestation{
				confirmed(curator, "first-hand", "2027-01-01", "proven"),
				att(stranger, "first-hand", "2027-01-10", [3]string{claimExact, "disputed", ""})},
			any: "proven", first: "proven"},
		{name: "a confirmation of a different claim does not count",
			atts: []doc.Attestation{att(curator, "first-hand", "2027-01-01", [3]string{"other", "confirmed", "proven"})},
			any:  "asserted", first: "asserted"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := input("trusted-only", c.atts...)
			in.Policy.Attestors[0].Issuer = c.pinIssuer
			got := level(in)
			if got.Any != c.any || got.FirstHand != c.first || got.Disputed != c.dis {
				t.Errorf("got %+v, want any=%s first-hand=%s disputed=%q", got, c.any, c.first, c.dis)
			}
		})
	}
}

func TestConfirmationNeverExceedsWhatThePublisherStates(t *testing.T) {
	in := input("trusted-only", att(curator, "first-hand", "2027-01-01", [3]string{claimExact, "confirmed", "proven"}))
	got := EffectiveLevel(in, &in.Index[0], artifact, claimExact, "tested")
	if got.Any != "tested" {
		t.Errorf("got %s, want tested", got.Any)
	}
}

// codes returns each finding as "SEVERITY code".
func codes(fs []Finding) string {
	var out []string
	for _, f := range fs {
		out = append(out, string(f.Severity)+" "+f.Code)
	}
	return strings.Join(out, ", ")
}

func TestEvaluate(t *testing.T) {
	proven := att(curator, "first-hand", "2027-01-01", [3]string{claimExact, "confirmed", "proven"})
	disputed := att(curator, "first-hand", "2027-01-10", [3]string{claimExact, "disputed", ""})
	require := func(in *Input, capability, min, basis string) {
		in.Policy.Require = append(in.Policy.Require, struct {
			Capability  string `json:"capability"`
			MinEvidence string `json:"min_evidence"`
			Basis       string `json:"basis"`
		}{capability, min, basis})
	}
	unvetted := func(in *Input) {
		in.Lock.Unvetted = append(in.Lock.Unvetted, struct {
			Dependency string `json:"dependency"`
			Version    string `json:"version"`
			Reason     string `json:"reason"`
		}{"left-pad", "1.0.0", "no block yet"})
	}
	except := func(in *Input, expires string) {
		in.Policy.Exceptions = append(in.Policy.Exceptions, struct {
			Dependency string `json:"dependency"`
			Reason     string `json:"reason"`
			Expires    string `json:"expires"`
		}{"left-pad", "accepted", expires})
	}

	cases := []struct {
		name  string
		trust string
		atts  []doc.Attestation
		edit  func(*Input)
		want  string
	}{
		{name: "everything holds", trust: "trusted-only", atts: []doc.Attestation{proven}},

		// Pinning is never configurable.
		{name: "open still fails on a changed manifest", trust: "open", atts: []doc.Attestation{proven},
			edit: func(in *Input) { in.Index[0].Digest = "sha256:changed" }, want: "FAIL manifest-changed"},
		{name: "open still fails on an artifact the manifest does not list", trust: "open", atts: []doc.Attestation{proven},
			edit: func(in *Input) { in.Lock.Blocks[0].Artifact.Commit = "decaf" },
			want: "FAIL artifact-not-listed, WARN claim-weakened"},
		{name: "open still fails on a block that is not in the index", trust: "open",
			edit: func(in *Input) { in.Lock.Blocks[0].Version = "9.9.9" }, want: "FAIL unknown-block"},
		{name: "open still fails on a stale lockfile", trust: "open", atts: []doc.Attestation{proven},
			edit: func(in *Input) { in.PolicyDigest = "sha256:new" }, want: "FAIL policy-changed"},
		{name: "a claim the manifest does not make", trust: "open", atts: []doc.Attestation{proven},
			edit: func(in *Input) { in.Lock.Blocks[0].ReliedOn[0].Claim = "gone" }, want: "FAIL unknown-claim"},

		// A relied-on claim that lost its backing.
		{name: "trusted-only fails on a weakened claim", trust: "trusted-only", want: "FAIL claim-weakened"},
		{name: "trusted-preferred warns on a weakened claim", trust: "trusted-preferred", want: "WARN claim-weakened"},
		{name: "open warns on a weakened claim", trust: "open", want: "WARN claim-weakened"},
		{name: "trusted-only fails on a disputed claim", trust: "trusted-only",
			atts: []doc.Attestation{proven, disputed}, want: "FAIL claim-disputed"},
		{name: "trusted-preferred warns on a disputed claim", trust: "trusted-preferred",
			atts: []doc.Attestation{proven, disputed}, want: "WARN claim-disputed"},

		// The policy's minimum evidence.
		{name: "a rule that is met", trust: "trusted-only", atts: []doc.Attestation{proven},
			edit: func(in *Input) { require(in, "serialization.*", "audited", "any") }},
		{name: "a rule for another capability does not apply", trust: "trusted-only",
			atts: []doc.Attestation{proven},
			edit: func(in *Input) { require(in, "transport.*", "proven", "first-hand") }},
		{name: "a prefix does not match a longer word", trust: "trusted-only", atts: []doc.Attestation{proven},
			edit: func(in *Input) {
				in.Index[0].Block.Capabilities = []string{"serialization-extra.x"}
				in.Lock.Blocks[0].ReliedOn[0].EffectiveLevel = "asserted"
				in.Attestations = nil
				require(in, "serialization.*", "proven", "any")
			}},
		{name: "trusted-only fails below the minimum", trust: "trusted-only",
			edit: func(in *Input) {
				in.Lock.Blocks[0].ReliedOn[0].EffectiveLevel = "asserted"
				require(in, "serialization.json.parse", "fuzzed", "any")
			}, want: "FAIL below-minimum"},
		{name: "trusted-preferred warns below the minimum", trust: "trusted-preferred",
			edit: func(in *Input) {
				in.Lock.Blocks[0].ReliedOn[0].EffectiveLevel = "asserted"
				require(in, "serialization.*", "fuzzed", "any")
			}, want: "WARN below-minimum"},
		{name: "open passes below the minimum", trust: "open",
			edit: func(in *Input) {
				in.Lock.Blocks[0].ReliedOn[0].EffectiveLevel = "asserted"
				require(in, "serialization.*", "fuzzed", "any")
			}},
		{name: "a first-hand rule is not met by a recorded attestation", trust: "trusted-only",
			atts: []doc.Attestation{att(curator, "recorded", "2027-01-01", [3]string{claimExact, "confirmed", "audited"})},
			edit: func(in *Input) {
				in.Lock.Blocks[0].ReliedOn[0].EffectiveLevel = "audited"
				require(in, "serialization.*", "audited", "first-hand")
			}, want: "FAIL below-minimum"},

		// Dependencies that are not blocks.
		{name: "trusted-only fails on an unvetted dependency", trust: "trusted-only",
			atts: []doc.Attestation{proven}, edit: unvetted, want: "FAIL unvetted"},
		{name: "trusted-preferred warns on an unvetted dependency", trust: "trusted-preferred",
			atts: []doc.Attestation{proven}, edit: unvetted, want: "WARN unvetted"},
		{name: "open passes an unvetted dependency", trust: "open", atts: []doc.Attestation{proven}, edit: unvetted},
		{name: "an exception turns the trusted-only failure into a warning", trust: "trusted-only",
			atts: []doc.Attestation{proven},
			edit: func(in *Input) { unvetted(in); except(in, "2027-06-30") }, want: "WARN unvetted-excepted"},
		{name: "an exception silences the trusted-preferred warning", trust: "trusted-preferred",
			atts: []doc.Attestation{proven}, edit: func(in *Input) { unvetted(in); except(in, "") }},
		{name: "an expired exception does nothing", trust: "trusted-only", atts: []doc.Attestation{proven},
			edit: func(in *Input) { unvetted(in); except(in, "2027-01-14") }, want: "FAIL unvetted"},

		// Smaller things.
		{name: "a policy with no attestors says so", trust: "open",
			edit: func(in *Input) {
				in.Policy.Attestors = nil
				in.Lock.Blocks[0].ReliedOn[0].EffectiveLevel = "asserted"
			}, want: "WARN no-attestors"},
		{name: "an acknowledged limitation the manifest does not list", trust: "open",
			atts: []doc.Attestation{proven},
			edit: func(in *Input) { in.Lock.Blocks[0].AcknowledgedLimitations = []string{"depth-limit", "gone"} },
			want: "WARN unknown-limitation"},
		{name: "failures are listed before warnings", trust: "trusted-preferred",
			edit: func(in *Input) { unvetted(in); in.PolicyDigest = "sha256:new" },
			want: "FAIL policy-changed, WARN claim-weakened, WARN unvetted"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := input(c.trust, c.atts...)
			if c.edit != nil {
				c.edit(in)
			}
			got := Evaluate(in)
			if codes(got) != c.want {
				t.Errorf("got %q, want %q", codes(got), c.want)
			}
			if Failed(got) != strings.Contains(c.want, "FAIL") {
				t.Errorf("Failed() = %v for %q", Failed(got), c.want)
			}
		})
	}
}

// Two statements from one attestor about one claim on one day must give the
// same result whichever is read first: files have no meaningful order.
func TestSameDayStatementsDoNotDependOnOrder(t *testing.T) {
	day := "2027-01-10"
	say := func(basis, verdict, level string) doc.Attestation {
		return att(curator, basis, day, [3]string{claimExact, verdict, level})
	}
	cases := []struct {
		name     string
		a, b     doc.Attestation
		any      string
		first    string
		disputed bool
	}{
		{"a dispute outweighs a withdrawal", say("first-hand", "disputed", ""), say("first-hand", "withdrawn", ""), "asserted", "asserted", true},
		{"a dispute outweighs a confirmation", say("first-hand", "disputed", ""), say("first-hand", "confirmed", "proven"), "asserted", "asserted", true},
		{"a withdrawal outweighs a confirmation", say("first-hand", "withdrawn", ""), say("first-hand", "confirmed", "proven"), "asserted", "asserted", false},
		{"the higher confirmation counts", say("first-hand", "confirmed", "fuzzed"), say("first-hand", "confirmed", "proven"), "proven", "proven", false},
		{"first-hand counts over recorded at the same level", say("recorded", "confirmed", "proven"), say("first-hand", "confirmed", "proven"), "proven", "proven", false},
		{"a higher recorded level counts over a lower first-hand one", say("recorded", "confirmed", "proven"), say("first-hand", "confirmed", "fuzzed"), "proven", "asserted", false},
	}
	for _, c := range cases {
		for _, order := range [][]doc.Attestation{{c.a, c.b}, {c.b, c.a}} {
			l := level(input("trusted-only", order...))
			if l.Any != c.any || l.FirstHand != c.first || (l.Disputed != "") != c.disputed {
				t.Errorf("%s: got %+v", c.name, l)
			}
		}
	}

	// A level the attestor is not trusted for must not displace one it is trusted for.
	weak := att(publisher, "first-hand", day, [3]string{claimExact, "confirmed", "proven"})
	good := att(publisher, "first-hand", day, [3]string{claimExact, "confirmed", "fuzzed"})
	for _, order := range [][]doc.Attestation{{weak, good}, {good, weak}} {
		if l := level(input("trusted-only", order...)); l.Any != "fuzzed" {
			t.Errorf("an untrusted level displaced a trusted one: %+v", l)
		}
	}
}

// A proven claim says nothing once a condition it rests on is broken, and a
// known hazard harms a caller who has not heard of it. The gate reports both
// until the lockfile says the project has taken them on.
func TestWhatTheCallerMustDoIsNeverSilent(t *testing.T) {
	proven := att(curator, "first-hand", "2027-01-01", [3]string{claimExact, "confirmed", "proven"})
	hazard := func(in *Input) {
		in.Index[0].Limitations = append(in.Index[0].Limitations,
			doc.Limitation{ID: "deep-drop", Kind: "hazard", Text: "Deep values overflow the stack.", CallerMust: "Set a depth limit."},
			doc.Limitation{ID: "no-comments", Kind: "scope", Text: "Comments are not read."})
	}
	condition := func(enforced string) func(*Input) {
		return func(in *Input) {
			in.Index[0].Claims[0].Conditions = []doc.Condition{{ID: "size-limit", Text: "The input is under 1 MiB.", Enforced: enforced}}
		}
	}
	both := func(edits ...func(*Input)) func(*Input) {
		return func(in *Input) {
			for _, e := range edits {
				e(in)
			}
		}
	}
	acknowledge := func(in *Input) { in.Lock.Blocks[0].AcknowledgedLimitations = []string{"deep-drop"} }
	ensure := func(id string) func(*Input) {
		return func(in *Input) { in.Lock.Blocks[0].ReliedOn[0].CallerEnsures = []string{id} }
	}
	cases := []struct {
		name  string
		trust string
		edit  func(*Input)
		want  string
	}{
		{"a hazard fails under trusted-only", "trusted-only", hazard, "FAIL hazard-not-acknowledged"},
		{"a hazard warns under trusted-preferred", "trusted-preferred", hazard, "WARN hazard-not-acknowledged"},
		{"a hazard warns even under open", "open", hazard, "WARN hazard-not-acknowledged"},
		{"an acknowledged hazard is quiet", "trusted-only", both(hazard, acknowledge), ""},
		{"a limitation of another kind is not a hazard", "trusted-only", func(in *Input) {
			in.Index[0].Limitations = append(in.Index[0].Limitations, doc.Limitation{ID: "no-comments", Kind: "scope", Text: "x"})
		}, ""},

		{"a condition left to the caller fails under trusted-only", "trusted-only", condition("caller"), "FAIL condition-not-ensured"},
		{"and warns under trusted-preferred", "trusted-preferred", condition("caller"), "WARN condition-not-ensured"},
		{"and warns even under open", "open", condition("caller"), "WARN condition-not-ensured"},
		{"a condition the project ensures is quiet", "trusted-only", both(condition("caller"), ensure("size-limit")), ""},
		{"a condition the block checks itself is quiet", "trusted-only", condition("run-time"), ""},
		{"a condition no caller can break is quiet", "trusted-only", condition("always"), ""},
		{"a condition of a claim the project does not rely on is quiet", "trusted-only", func(in *Input) {
			in.Index[0].Claims = append(in.Index[0].Claims, doc.Claim{ID: "other", Evidence: "proven",
				Conditions: []doc.Condition{{ID: "size-limit", Text: "x", Enforced: "caller"}}})
		}, ""},
		{"ensuring a condition the claim does not have is reported", "trusted-only", ensure("size-limit"), "WARN unknown-condition"},
		{"ensuring a condition the block checks itself is reported", "trusted-only",
			both(condition("run-time"), ensure("size-limit")), "WARN unknown-condition"},
		{"ensuring the wrong condition leaves the right one open", "trusted-only",
			both(condition("caller"), ensure("other")), "FAIL condition-not-ensured, WARN unknown-condition"},
		{"a hazard and a condition are each reported", "trusted-only", both(hazard, condition("caller")),
			"FAIL hazard-not-acknowledged, FAIL condition-not-ensured"},
	}
	for _, c := range cases {
		in := input(c.trust, proven)
		c.edit(in)
		if got := codes(Evaluate(in)); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}

	in := input("trusted-only", proven)
	hazard(in)
	condition("caller")(in)
	text := ""
	for _, f := range Evaluate(in) {
		text += f.Message + "\n"
	}
	for _, want := range []string{"Deep values overflow the stack.", "Set a depth limit.", "The input is under 1 MiB.", "size-limit", "deep-drop"} {
		if !strings.Contains(text, want) {
			t.Errorf("the findings do not say %q:\n%s", want, text)
		}
	}
}

// Claims that state the same condition share one finding, which names the
// claims still open, so that a block with many claims stays readable.
func TestAConditionSharedByClaimsIsReportedOnce(t *testing.T) {
	in := input("trusted-only", att(curator, "first-hand", "2027-01-01",
		[3]string{claimExact, "confirmed", "proven"}, [3]string{"bounded", "confirmed", "proven"}))
	size := []doc.Condition{{ID: "size-limit", Text: "The input is under 1 MiB.", Enforced: "caller"}}
	in.Index[0].Claims[0].Conditions = size
	in.Index[0].Claims = append(in.Index[0].Claims,
		doc.Claim{ID: "bounded", Evidence: "proven", Conditions: size},
		doc.Claim{ID: "other-text", Evidence: "proven",
			Conditions: []doc.Condition{{ID: "size-limit", Text: "The input is under 1 GiB.", Enforced: "caller"}}})
	b := &in.Lock.Blocks[0]
	b.ReliedOn = append(b.ReliedOn, doc.Relied{Claim: "bounded", EffectiveLevel: "proven"})

	fs := Evaluate(in)
	if codes(fs) != "FAIL condition-not-ensured" || !strings.Contains(fs[0].Message, claimExact) || !strings.Contains(fs[0].Message, "bounded") {
		t.Fatalf("two claims, one condition: %v", fs)
	}
	b.ReliedOn[0].CallerEnsures = []string{"size-limit"}
	fs = Evaluate(in)
	if codes(fs) != "FAIL condition-not-ensured" || strings.Contains(fs[0].Message, claimExact) || !strings.Contains(fs[0].Message, "bounded") {
		t.Fatalf("ensured for one claim only: %v", fs)
	}
	b.ReliedOn[1].CallerEnsures = []string{"size-limit"}
	if fs = Evaluate(in); len(fs) != 0 {
		t.Fatalf("ensured for both: %v", fs)
	}
	// The same id with other words is another condition, and is not merged.
	b.ReliedOn = append(b.ReliedOn, doc.Relied{Claim: "other-text", EffectiveLevel: "asserted"})
	fs = Evaluate(in)
	if codes(fs) != "FAIL condition-not-ensured" || !strings.Contains(fs[0].Message, "1 GiB") {
		t.Fatalf("same id, other text: %v", fs)
	}
}

// An image that says which commit it was built from is still pinned by its
// digest: evidence about the commit is not evidence about the image.
func TestAnImageIsPinnedByItsDigest(t *testing.T) {
	image := doc.Artifact{Type: "oci-image", Ref: "ghcr.io/x/y", Commit: "c0ffee", Digest: "sha256:aa"}
	if image.Pin() != "sha256:aa" {
		t.Errorf("pin = %q", image.Pin())
	}
	source := doc.Artifact{Type: "git", Repo: "https://example.test/repo", Commit: "c0ffee"}
	if source.Is(image) || image.Is(source) {
		t.Error("the source and the image built from it were taken for one artifact")
	}
	if !image.Is(image) || !source.Is(source) {
		t.Error("an artifact is not itself")
	}
}

// A condition left to the caller is met when the project goes through what
// another claim is about, the manifest names that claim for the condition,
// and the lockfile relies on it. A claim weaker than the one it protects is
// allowed, and said.
func TestAConditionMetThroughAnotherClaim(t *testing.T) {
	build := func(checkedLevel string) *Input {
		in := input("trusted-only", att(curator, "first-hand", "2027-01-01",
			[3]string{claimExact, "confirmed", "proven"}, [3]string{"checked", "confirmed", checkedLevel}))
		in.Index[0].Claims[0].Subjects = []string{"parse"}
		in.Index[0].Claims[0].Conditions = []doc.Condition{
			{ID: "size-limit", Text: "The input is under 1 MiB.", Enforced: "caller", MetBy: []string{"checked"}}}
		in.Index[0].Claims = append(in.Index[0].Claims,
			doc.Claim{ID: "checked", Subjects: []string{"parse_checked"}, Evidence: checkedLevel},
			doc.Claim{ID: "other", Subjects: []string{"format"}, Evidence: "proven"})
		return in
	}
	met := []doc.Met{{Condition: "size-limit", Claim: "checked"}}

	in := build("proven")
	b := &in.Lock.Blocks[0]
	if fs := Evaluate(in); codes(fs) != "FAIL condition-not-ensured" {
		t.Fatalf("nothing accepted: %v", fs)
	}
	// Named in the lockfile, and not relied on: the claim's level is unknown.
	b.ReliedOn[0].MetBy = met
	if fs := Evaluate(in); codes(fs) != "FAIL condition-not-ensured, WARN unknown-condition" {
		t.Fatalf("met by a claim the lockfile does not rely on: %v", fs)
	}
	b.ReliedOn = append(b.ReliedOn, doc.Relied{Claim: "checked", EffectiveLevel: "proven"})
	if fs := Evaluate(in); len(fs) != 0 {
		t.Fatalf("met through a claim as strong: %v", fs)
	}
	// A claim the manifest does not name for the condition meets nothing.
	b.ReliedOn[0].MetBy = []doc.Met{{Condition: "size-limit", Claim: "other"}}
	b.ReliedOn = append(b.ReliedOn, doc.Relied{Claim: "other", EffectiveLevel: "asserted"})
	if fs := Evaluate(in); codes(fs) != "FAIL condition-not-ensured, WARN unknown-condition" {
		t.Fatalf("met by a claim the manifest does not name: %v", fs)
	}
	// Two claims named for one condition: the wrong one is reported
	// whichever comes first, and the right one still meets the condition.
	for _, both := range [][]doc.Met{
		{{Condition: "size-limit", Claim: "other"}, {Condition: "size-limit", Claim: "checked"}},
		{{Condition: "size-limit", Claim: "checked"}, {Condition: "size-limit", Claim: "other"}},
	} {
		b.ReliedOn[0].MetBy = both
		if fs := Evaluate(in); codes(fs) != "WARN unknown-condition" {
			t.Fatalf("two claims named for one condition, %v: %v", both, fs)
		}
	}
	// A condition the claim does not have.
	b.ReliedOn[0].MetBy = []doc.Met{{Condition: "size-limit", Claim: "checked"}, {Condition: "no-such", Claim: "checked"}}
	if fs := Evaluate(in); codes(fs) != "WARN unknown-condition" {
		t.Fatalf("a condition the claim does not have: %v", fs)
	}

	in = build("tested")
	b = &in.Lock.Blocks[0]
	b.ReliedOn[0].MetBy = met
	b.ReliedOn = append(b.ReliedOn, doc.Relied{Claim: "checked", EffectiveLevel: "tested"})
	fs := Evaluate(in)
	if codes(fs) != "WARN condition-met-by-weaker-claim" {
		t.Fatalf("met through a weaker claim: %v", fs)
	}
	for _, want := range []string{"proven", "tested", "parse_checked", "size-limit"} {
		if !strings.Contains(fs[0].Message, want) {
			t.Errorf("the finding does not say %q: %s", want, fs[0].Message)
		}
	}
}

// imageInput is a project that pins a container image whose publisher's
// build signed the image and nothing else. The registry wrote the manifest.
func imageInput(trust string, describedByCurator bool) *Input {
	image := doc.Artifact{Type: "oci-image", Ref: "registry.example/json", Digest: "sha256:image"}
	in := input(trust)
	in.Index[0].Artifacts = []doc.Artifact{image}
	in.Lock.Blocks[0].Artifact = image
	files := releaseProvenance()
	files.Files = []string{image.Digest}
	in.Provenance = []doc.Provenance{files}
	confirm := att(curator, "first-hand", "2027-01-01", [3]string{claimExact, "confirmed", "proven"})
	confirm.Subject = image
	confirm.Predicate.Role = "re-runner"
	in.Attestations = []doc.Attestation{confirm}
	if describedByCurator {
		describe := att(curator, "recorded", "2027-01-01")
		describe.Subject = image
		describe.Source = "sha256:description"
		describe.Predicate.Role = "curator"
		in.Attestations = append(in.Attestations, describe)
	}
	return in
}

// The publisher's signature on its files says where they came from. It does
// not say the publisher agrees with a description someone else wrote, so
// verify says whose description it is, under every trust level.
func TestADescriptionThePublisherDidNotSignIsSaidOutLoud(t *testing.T) {
	for _, trust := range []string{"trusted-only", "trusted-preferred", "open"} {
		got := Evaluate(imageInput(trust, true))
		if len(got) != 1 || got[0].Code != "described-by-curator" || got[0].Severity != Warn ||
			!strings.Contains(got[0].Message, `attestor "curator" wrote this description`) {
			t.Errorf("%s: %v, want one warning described-by-curator", trust, got)
		}
		// When a build of the publisher's signed the manifest too, in a
		// statement of its own, the description is the publisher's and
		// there is nothing to warn of. The curator still shows the origin.
		signedToo := imageInput(trust, true)
		words := releaseProvenance()
		words.Files, words.Source = []string{signedToo.Index[0].Digest}, "sha256:words"
		signedToo.Provenance = append(signedToo.Provenance, words)
		if got := Evaluate(signedToo); len(got) != 0 {
			t.Errorf("%s, with the manifest signed by the publisher's build: %v, want nothing", trust, got)
		}
		// Without anyone trusted behind the description, the signed files
		// alone do not make a block: a confirmation of its claims by the
		// same attestor is not a description.
		got = Evaluate(imageInput(trust, false))
		want := Warn
		if trust == "trusted-only" {
			want = Fail
		}
		if len(got) != 1 || got[0].Code != "origin-not-shown" || got[0].Severity != want {
			t.Errorf("%s, no description: %v, want one %s origin-not-shown", trust, got, want)
		}
	}
}

func audit(by, version, commit, to string) doc.Audit {
	a := doc.Audit{Report: "https://example.test/report.pdf", By: by, To: to}
	a.Covers.Version, a.Covers.Commit = version, commit
	return a
}

// A claim that rests on an audit says which code was audited. When that is
// not this block's code, verify says so and the level is left alone.
func TestAnAuditOfOtherCodeIsSaidOutLoud(t *testing.T) {
	for name, tc := range map[string]struct {
		audits []doc.Audit
		want   string
	}{
		"no audit named":             {nil, "does not say which version any audit covered"},
		"an older version":           {[]doc.Audit{audit("Auditors Ltd", "0.16.0", "", "2020-06-14")}, "no audit covers version 1.0.0: Auditors Ltd audited 0.16.0 (2020-06-14)"},
		"another commit":             {[]doc.Audit{audit("Auditors Ltd", "", strings.Repeat("a", 40), "")}, "Auditors Ltd audited commit aaaa"},
		"this version":               {[]doc.Audit{audit("Auditors Ltd", "1.0.0", "", "2026-11-01")}, ""},
		"this commit":                {[]doc.Audit{audit("Auditors Ltd", "", strings.Repeat("b", 40), "")}, ""},
		"an old audit and a new one": {[]doc.Audit{audit("Auditors Ltd", "0.16.0", "", ""), audit("Others", "1.0.0", "", "")}, ""},
	} {
		in := input("trusted-only", att(curator, "recorded", "2027-01-01", [3]string{claimExact, "confirmed", "audited"}))
		m := &in.Index[0]
		m.Source.Commit = strings.Repeat("b", 40)
		m.Claims[0].Evidence = "audited"
		m.Claims[0].Review.Audits = tc.audits
		in.Lock.Blocks[0].ReliedOn[0].EffectiveLevel = "audited"
		got := Evaluate(in)
		switch {
		case tc.want == "" && len(got) != 0:
			t.Errorf("%s: %v, want nothing", name, got)
		case tc.want != "" && (len(got) != 1 || got[0].Code != "audit-of-other-code" || got[0].Severity != Warn || !strings.Contains(got[0].Message, tc.want)):
			t.Errorf("%s: %v, want a warning with %q", name, got, tc.want)
		}
	}
	// A claim stated at another level has no audit to compare.
	in := input("trusted-only", att(curator, "first-hand", "2027-01-01", [3]string{claimExact, "confirmed", "proven"}))
	if got := Evaluate(in); len(got) != 0 {
		t.Errorf("a proven claim: %v", got)
	}
}

// A policy rule is met only by a claim about the whole of the capability
// it names. A proof of one part does not make the block proven.
func TestARuleCountsOnlyClaimsAboutTheWholeOfItsCapability(t *testing.T) {
	const part, other = "json-hmac-part", "json-other-capability"
	build := func(change func(m *doc.IndexedManifest)) []Finding {
		in := input("trusted-only",
			att(curator, "first-hand", "2027-01-01", [3]string{claimExact, "confirmed", "fuzzed"}),
			att(curator, "first-hand", "2027-01-01", [3]string{part, "confirmed", "proven"}),
			att(curator, "first-hand", "2027-01-01", [3]string{other, "confirmed", "proven"}))
		m := &in.Index[0]
		m.Block.Capabilities = []string{"serialization.json.parse", "serialization.json.ijson-check"}
		m.Claims[0].Evidence = "fuzzed"
		m.Claims = append(m.Claims, doc.Claim{ID: part, Evidence: "proven"}, doc.Claim{ID: other, Evidence: "proven"})
		in.Lock.Blocks[0].ReliedOn = []doc.Relied{
			{Claim: claimExact, EffectiveLevel: "fuzzed"}, {Claim: part, EffectiveLevel: "proven"}, {Claim: other, EffectiveLevel: "proven"},
		}
		in.Policy.Require = append(in.Policy.Require, struct {
			Capability  string `json:"capability"`
			MinEvidence string `json:"min_evidence"`
			Basis       string `json:"basis"`
		}{"serialization.json.parse", "proven", ""})
		change(m)
		return Evaluate(in)
	}
	// As the format was: every claim is about everything, so the proofs count.
	if got := build(func(*doc.IndexedManifest) {}); len(got) != 0 {
		t.Errorf("claims that name no capability and no extent: %v", got)
	}
	got := build(func(m *doc.IndexedManifest) {
		m.Claims[1].Extent = "part"
		m.Claims[2].Capabilities = []string{"serialization.json.ijson-check"}
	})
	if len(got) != 1 || got[0].Code != "below-minimum" || got[0].Severity != Fail ||
		!strings.Contains(got[0].Message, "cover the whole of serialization.json.parse reach fuzzed") {
		t.Errorf("a proof of a part and a proof about another capability: %v", got)
	}
	// One of them is about the whole of the capability after all.
	if got := build(func(m *doc.IndexedManifest) { m.Claims[1].Extent = "part" }); len(got) != 0 {
		t.Errorf("a proof of a part beside a whole proof: %v", got)
	}
}

// publisherBuild is how a certificate names a workflow of the block's own
// source repository.
const (
	publisherBuild = sourceRepo + "/.github/workflows/release.yml@refs/tags/v1.0.0"
	githubActions  = "https://token.actions.githubusercontent.com"
)

// about builds a statement on the block as a whole. The subject is left
// empty: a word on the block version does not depend on an artifact.
func about(signer, issuer, issued, verdict, reason string) doc.Attestation {
	var a doc.Attestation
	a.Signer.Identity, a.Signer.Issuer = signer, issuer
	a.Source = "sha256:" + signer + issued + verdict
	a.Predicate.ManifestDigest = digestM
	a.Predicate.Issued = issued
	a.Predicate.Block = &doc.BlockWord{Name: "json", Version: "1.0.0", Verdict: verdict, Reason: reason}
	return a
}

func TestAWithdrawnBlock(t *testing.T) {
	gone := about(publisherBuild, githubActions, "2027-01-05", "withdrawn", "it reads past the end of its input")
	back := about(publisherBuild, githubActions, "2027-01-08", "restored", "")
	byCurator := about(curator, "", "2027-01-06", "withdrawn", "listed by mistake")
	curatorBack := about(curator, "", "2027-01-09", "restored", "")
	elsewhere := about("https://github.com/someone/else/.github/workflows/x.yml@refs/heads/main", githubActions, "2027-01-05", "withdrawn", "spite")
	sameAddressOtherService := about(publisherBuild, "https://accounts.example.test", "2027-01-05", "withdrawn", "spite")
	later := about(publisherBuild, githubActions, "2027-12-01", "withdrawn", "not yet")
	other := gone
	other.Predicate.ManifestDigest = "sha256:another"
	lapsed := gone
	lapsed.Predicate.Expires = "2027-01-06"
	sameDayBack := about(publisherBuild, githubActions, "2027-01-05", "restored", "")
	// The same workflow at a later tag, and another workflow of the repository.
	backAtNextTag := about(sourceRepo+"/.github/workflows/release.yml@refs/tags/v1.0.1", githubActions, "2027-01-08", "restored", "")
	otherWorkflow := sourceRepo + "/.github/workflows/docs.yml@refs/heads/some-branch"
	backByOtherWorkflow := about(otherWorkflow, githubActions, "2027-01-08", "restored", "")
	goneByOtherWorkflow := about(otherWorkflow, githubActions, "2027-01-07", "withdrawn", "found by the docs build")
	// The publisher's workflow, called from someone else's repository: the
	// certificate carries the workflow's address and says where it ran.
	calledFromElsewhere := gone
	calledFromElsewhere.Signer.Repo = "https://github.com/someone/else"
	ranAtHome := gone
	ranAtHome.Signer.Repo = sourceRepo

	otherVersion, otherName := gone, gone
	otherVersion.Predicate.Block = &doc.BlockWord{Name: "json", Version: "1.0.1", Verdict: "withdrawn", Reason: "x"}
	otherName.Predicate.Block = &doc.BlockWord{Name: "yaml", Version: "1.0.0", Verdict: "withdrawn", Reason: "x"}
	for _, c := range []struct {
		name string
		atts []doc.Attestation
		by   string
	}{
		{"nothing said", nil, ""},
		{"the publisher's own build", []doc.Attestation{gone}, ThePublisher},
		{"an attestor the policy trusts", []doc.Attestation{byCurator}, "curator"},
		{"both: the publisher is named", []doc.Attestation{byCurator, gone}, ThePublisher},
		{"a build of another repository", []doc.Attestation{elsewhere}, ""},
		{"the same address from another service", []doc.Attestation{sameAddressOtherService}, ""},
		{"the publisher's workflow run from another repository", []doc.Attestation{calledFromElsewhere}, ""},
		{"the certificate names the publisher's repository", []doc.Attestation{ranAtHome}, ThePublisher},
		{"a stranger", []doc.Attestation{about(stranger, "", "2027-01-05", "withdrawn", "spite")}, ""},
		{"restored by the one who withdrew", []doc.Attestation{gone, back}, ""},
		{"restored, whatever the order read", []doc.Attestation{back, gone}, ""},
		{"restored by someone else", []doc.Attestation{gone, curatorBack}, ThePublisher},
		{"restored by the same workflow at its next tag", []doc.Attestation{gone, backAtNextTag}, ""},
		{"restored by another workflow of the repository", []doc.Attestation{gone, backByOtherWorkflow}, ThePublisher},
		{"any workflow of the repository can withdraw", []doc.Attestation{goneByOtherWorkflow}, ThePublisher},
		{"withdrawn by two workflows, restored by one", []doc.Attestation{gone, goneByOtherWorkflow, back}, ThePublisher},
		{"one restores, the other still stands", []doc.Attestation{gone, back, byCurator}, "curator"},
		{"both words on one day", []doc.Attestation{sameDayBack, gone}, ThePublisher},
		{"dated after today", []doc.Attestation{later}, ""},
		{"signed when the version's manifest was worded otherwise", []doc.Attestation{other}, ThePublisher},
		{"about another version", []doc.Attestation{otherVersion}, ""},
		{"about another block", []doc.Attestation{otherName}, ""},
		{"a withdrawal does not lapse", []doc.Attestation{lapsed}, ThePublisher},
	} {
		in := input("trusted-only", c.atts...)
		w := Withdrawn(in, &in.Index[0])
		got := ""
		if w != nil {
			got = w.By
		}
		if got != c.by {
			t.Errorf("%s: withdrawn by %q, want %q", c.name, got, c.by)
		}
	}

	proven := att(curator, "first-hand", "2027-01-01", [3]string{claimExact, "confirmed", "proven"})
	for trust, want := range map[string]string{
		"trusted-only": "FAIL block-withdrawn", "trusted-preferred": "FAIL block-withdrawn", "open": "WARN block-withdrawn",
	} {
		in := input(trust, proven, gone)
		if got := codes(Evaluate(in)); got != want {
			t.Errorf("%s: %s, want %s", trust, got, want)
		}
		// The same, when the project pinned an index from before the
		// withdrawal and learns of it as news.
		in = input(trust, proven)
		in.News = []doc.Attestation{gone}
		if got := codes(Evaluate(in)); got != want {
			t.Errorf("%s, as news: %s, want %s", trust, got, want)
		}
	}
	in := input("trusted-only", proven, gone)
	fs := Evaluate(in)
	if len(fs) != 1 || !strings.Contains(fs[0].Message, "its publisher has withdrawn this block version: it reads past the end of its input") {
		t.Errorf("the finding should say who and why: %v", fs)
	}
}

func TestThePublisherTakingAClaimBack(t *testing.T) {
	proven := att(curator, "first-hand", "2027-01-01", [3]string{claimExact, "confirmed", "proven"})
	own := func(issued, verdict, level string) doc.Attestation {
		a := att(publisherBuild, "first-hand", issued, [3]string{claimExact, verdict, level})
		a.Signer.Issuer = githubActions
		return a
	}
	// Nobody has to trust a publisher to believe it when it takes its own
	// claim back: the policy here does not name this build.
	proven.Source = "sha256:" + strings.Repeat("a", 64)
	if b := Backing(input("trusted-only", proven), &input("trusted-only").Index[0], artifact, claimExact); len(b) != 1 {
		t.Fatalf("before anything is taken back the claim should have backing, got %v", b)
	}
	for _, verdict := range []string{"withdrawn", "disputed"} {
		in := input("trusted-only", proven, own("2027-01-05", verdict, ""))
		if l := level(in); !l.Withdrawn || l.Any != "asserted" || l.FirstHand != "asserted" {
			t.Errorf("%s by the publisher: %+v", verdict, l)
		}
		if got := codes(Evaluate(in)); got != "FAIL claim-withdrawn" {
			t.Errorf("%s by the publisher: %s", verdict, got)
		}
		if b := Backing(in, &in.Index[0], artifact, claimExact); b != nil {
			t.Errorf("a claim taken back has no backing, got %v", b)
		}
	}
	for trust, want := range map[string]string{"trusted-preferred": "WARN claim-withdrawn", "open": "WARN claim-withdrawn"} {
		if got := codes(Evaluate(input(trust, proven, own("2027-01-05", "withdrawn", "")))); got != want {
			t.Errorf("%s: %s, want %s", trust, got, want)
		}
	}
	// The publisher's newest word counts: confirming again later undoes
	// its own withdrawal, in the index and as news, and an earlier
	// confirmation does not.
	in := input("trusted-only", proven, own("2027-01-05", "withdrawn", ""), own("2027-01-08", "confirmed", "proven"))
	if l := level(in); l.Withdrawn || l.Any != "proven" {
		t.Errorf("withdrawn and then confirmed again by the publisher: %+v", l)
	}
	if b := Backing(in, &in.Index[0], artifact, claimExact); len(b) != 1 {
		t.Errorf("the curator's backing should stand again, got %v", b)
	}
	in = input("trusted-only", proven)
	in.News = []doc.Attestation{own("2027-01-05", "withdrawn", ""), own("2027-01-08", "confirmed", "proven")}
	if got := codes(Evaluate(in)); got != "" {
		t.Errorf("withdrawn and confirmed again, both as news: %s", got)
	}
	in = input("trusted-only", proven, own("2027-01-03", "confirmed", "proven"), own("2027-01-05", "withdrawn", ""))
	if l := level(in); !l.Withdrawn {
		t.Errorf("confirmed and then withdrawn by the publisher: %+v", l)
	}
	// A take-back does not lapse on the expires date of its statement,
	// which is there for what the statement confirms.
	lapsing := own("2027-01-05", "withdrawn", "")
	lapsing.Predicate.Expires = "2027-01-10"
	if l := level(input("trusted-only", proven, lapsing)); !l.Withdrawn {
		t.Errorf("a take-back in a statement that has expired: %+v", l)
	}
	old := att(curator, "first-hand", "2027-01-03", [3]string{claimExact, "disputed", ""})
	old.Predicate.Expires = "2027-01-10"
	early := att(curator, "first-hand", "2027-01-01", [3]string{claimExact, "confirmed", "proven"})
	if got := codes(Evaluate(input("trusted-only", early, old))); got != "FAIL claim-disputed" {
		t.Errorf("a dispute in a statement that has expired: %s", got)
	}
	// A later confirmation undoes a take-back for good, also once the
	// confirmation itself has expired: it then gives nothing, and what was
	// taken back before it does not come back. So for the publisher and for
	// a trusted attestor, in the index and as news.
	again := own("2027-01-08", "confirmed", "proven")
	again.Predicate.Expires = "2027-01-12"
	in = input("trusted-only", proven, own("2027-01-05", "withdrawn", ""), again)
	if l := level(in); l.Withdrawn || l.Any != "proven" {
		t.Errorf("withdrawn, then confirmed in a statement that has expired: %+v", l)
	}
	in = input("trusted-only", proven)
	in.News = []doc.Attestation{own("2027-01-05", "withdrawn", ""), again}
	if got := codes(Evaluate(in)); got != "" {
		t.Errorf("the same as news: %s", got)
	}
	doubt := att(curator, "first-hand", "2027-01-05", [3]string{claimExact, "disputed", ""})
	sure := att(curator, "first-hand", "2027-01-08", [3]string{claimExact, "confirmed", "proven"})
	sure.Predicate.Expires = "2027-01-12"
	// The curator's own early confirmation is not brought back by this:
	// it disputed after it. The claim is no longer disputed, and no
	// longer backed.
	if got := codes(Evaluate(input("trusted-only", proven, doubt, sure))); got != "FAIL claim-weakened" {
		t.Errorf("an attestor disputes, then confirms in a statement that has expired: %s", got)
	}
	in = input("trusted-only", proven)
	in.News = []doc.Attestation{doubt, sure}
	if got := codes(Evaluate(in)); got != "" {
		t.Errorf("the same as news leaves the index's own word standing: %s", got)
	}
	// With nothing taken back in between, an older confirmation that has
	// not expired counts on.
	if got := codes(Evaluate(input("trusted-only", proven, sure))); got != "" {
		t.Errorf("an expired confirmation after one that has not expired: %s", got)
	}
	// Its confirmation is worth what the policy says, which here is nothing.
	if l := level(input("trusted-only", own("2027-01-05", "confirmed", "proven"))); l.Withdrawn || l.Any != "asserted" {
		t.Errorf("a publisher the policy does not trust confirms: %+v", l)
	}
	// A stranger's build takes nothing away.
	other := att("https://github.com/someone/else/.github/workflows/x.yml@refs/heads/main", "first-hand", "2027-01-05", [3]string{claimExact, "withdrawn", ""})
	other.Signer.Issuer = githubActions
	if l := level(input("trusted-only", proven, other)); l.Withdrawn || l.Any != "proven" {
		t.Errorf("a build of another repository withdraws: %+v", l)
	}
}

func TestNewsOnlyTakesAway(t *testing.T) {
	proven := att(curator, "first-hand", "2027-01-01", [3]string{claimExact, "confirmed", "proven"})
	disputed := att(curator, "first-hand", "2027-01-10", [3]string{claimExact, "disputed", ""})

	// A confirmation that arrives as news adds nothing: the level is what
	// the pinned index gives.
	in := input("trusted-only")
	in.News = []doc.Attestation{proven}
	if got := codes(Evaluate(in)); got != "FAIL claim-weakened" {
		t.Errorf("a confirmation as news: %s", got)
	}
	// A dispute that arrives as news counts as if it were in the index.
	in = input("trusted-only", proven)
	in.News = []doc.Attestation{disputed}
	if got := codes(Evaluate(in)); got != "FAIL claim-disputed" {
		t.Errorf("a dispute as news: %s", got)
	}
	// The same signer confirming again, later and also as news, undoes its
	// dispute. What counts is then the index's own word, and no more: a
	// higher level in the news is not taken.
	stated := in.Index[0].Claims[0].Evidence
	again := att(curator, "first-hand", "2027-01-12", [3]string{claimExact, "confirmed", "proven"})
	in.News = []doc.Attestation{disputed, again}
	if got := codes(Evaluate(in)); got != "" {
		t.Errorf("a dispute and a later confirmation as news: %s", got)
	}
	tested := att(curator, "first-hand", "2027-01-01", [3]string{claimExact, "confirmed", "tested"})
	in = input("trusted-only", tested)
	in.News = []doc.Attestation{disputed, again}
	if got := codes(Evaluate(in)); got != "FAIL claim-weakened" {
		t.Errorf("news must not raise a level (stated %s): %s", stated, got)
	}
	// An earlier confirmation in the news does not undo a later dispute.
	in = input("trusted-only", proven)
	in.News = []doc.Attestation{disputed, att(curator, "first-hand", "2027-01-08", [3]string{claimExact, "confirmed", "proven"})}
	if got := codes(Evaluate(in)); got != "FAIL claim-disputed" {
		t.Errorf("a confirmation and a later dispute as news: %s", got)
	}
	// A signer withdrawing, in the news, a dispute the index holds would
	// give the claim back its level. News does not do that.
	const other = "https://github.com/example/auditor/.github/workflows/audit.yml@refs/heads/main"
	in = input("trusted-only", proven, att(other, "first-hand", "2027-01-02", [3]string{claimExact, "disputed", ""}))
	in.Policy.Attestors = append(in.Policy.Attestors, in.Policy.Attestors[0])
	in.Policy.Attestors[len(in.Policy.Attestors)-1].ID = "auditor"
	in.Policy.Attestors[len(in.Policy.Attestors)-1].Identity = other
	if got := codes(Evaluate(in)); got != "FAIL claim-disputed" {
		t.Fatalf("a second trusted attestor disputes: %s", got)
	}
	in.News = []doc.Attestation{att(other, "first-hand", "2027-01-10", [3]string{claimExact, "withdrawn", ""})}
	if got := codes(Evaluate(in)); got != "FAIL claim-disputed" {
		t.Errorf("a dispute in the index, withdrawn in the news: %s", got)
	}
	marked := TakesAway([]doc.Attestation{proven})
	if len(marked) != 1 || !marked[0].News || proven.News {
		t.Errorf("marked %+v, and the statement given says news: %v", marked, proven.News)
	}
}
