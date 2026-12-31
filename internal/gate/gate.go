// Package gate decides whether a project's lockfile still holds under its policy.
package gate

import (
	"fmt"
	"sort"
	"strings"

	"github.com/bricsen/bricsen/internal/doc"
)

// Severity says what a finding does to the build.
type Severity string

const (
	Fail Severity = "FAIL"
	Warn Severity = "WARN"
)

// Finding is one thing the gate has to say.
type Finding struct {
	Severity Severity
	Code     string
	Subject  string // a block or a dependency
	Message  string
}

func (f Finding) String() string {
	return fmt.Sprintf("%s [%s] %s: %s", f.Severity, f.Code, f.Subject, f.Message)
}

// Input is everything the gate reads.
type Input struct {
	Policy       *doc.Policy
	PolicyDigest string
	Lock         *doc.Lock
	Index        []doc.IndexedManifest
	Attestations []doc.Attestation
	Provenance   []doc.Provenance
	Today        string // YYYY-MM-DD
}

var rank = map[string]int{"asserted": 0, "tested": 1, "fuzzed": 2, "audited": 3, "proven": 4}

// Level is what a claim is worth to one project.
type Level struct {
	Any       string // the highest level from any attestor the policy trusts
	FirstHand string // the same, counting only attestors who did the work themselves
	Disputed  string // the id of a trusted attestor who disputes the claim, if any
}

// severity picks what a finding does under each trust level. "" means it passes.
func severity(trust string, only, preferred, open Severity) Severity {
	switch trust {
	case "trusted-only":
		return only
	case "trusted-preferred":
		return preferred
	}
	return open
}

func attestorFor(p *doc.Policy, a *doc.Attestation) *doc.Attestor {
	for i := range p.Attestors {
		t := &p.Attestors[i]
		if t.Identity == a.Signer.Identity && (t.Issuer == "" || t.Issuer == a.Signer.Issuer) {
			return t
		}
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// word is what one attestor says about one claim in one attestation.
type word struct {
	verdict, level, basis, issued, source string
}

// latestWords gives each trusted attestor's newest word on a claim, by
// attestor id, and the levels the policy trusts each attestor for. It is the
// one place that decides which attestations count, so that the level and the
// attestations recorded as backing it cannot disagree.
func latestWords(in *Input, m *doc.IndexedManifest, artifact doc.Artifact, claimID string) (map[string]word, map[string][]string) {
	latest := map[string]word{}
	levels := map[string][]string{}
	for i := range in.Attestations {
		a := &in.Attestations[i]
		p := &a.Predicate
		if !a.Subject.Is(artifact) || p.ManifestDigest != m.Digest {
			continue
		}
		if p.Issued > in.Today || (p.Expires != "" && p.Expires < in.Today) {
			continue
		}
		t := attestorFor(in.Policy, a)
		if t == nil {
			continue
		}
		levels[t.ID] = t.Levels
		for _, c := range p.Claims {
			if c.ID != claimID {
				continue
			}
			w := word{c.Verdict, c.Level, p.Basis, p.Issued, a.Source}
			old, seen := latest[t.ID]
			if !seen || w.issued > old.issued {
				latest[t.ID] = w
				continue
			}
			if w.issued < old.issued {
				continue
			}
			nw, ow := weight(w.verdict, w.level, w.basis, t.Levels), weight(old.verdict, old.level, old.basis, t.Levels)
			// Two statements of equal weight have the same effect, so the
			// file named for them is picked by digest, not by reading order.
			if nw > ow || (nw == ow && w.source < old.source) {
				latest[t.ID] = w
			}
		}
	}
	return latest, levels
}

// Backing names the attestation files that a claim's level rests on: each
// trusted attestor's newest word, when it confirms the claim at a level the
// policy trusts that attestor for. A confirmation that was later withdrawn,
// or made at a level the attestor is not trusted for, is not among them. A
// disputed claim has none.
func Backing(in *Input, m *doc.IndexedManifest, artifact doc.Artifact, claimID string) []string {
	latest, levels := latestWords(in, m, artifact, claimID)
	var out []string
	for id, w := range latest {
		if w.verdict == "disputed" {
			return nil
		}
		if w.verdict == "confirmed" && w.source != "" && contains(levels[id], w.level) {
			out = append(out, w.source)
		}
	}
	sort.Strings(out)
	return out
}

// EffectiveLevel works out what one claim is worth: the highest level that a
// trusted attestor confirms for this exact artifact and manifest, today.
//
//   - An attestation counts only if its signer is in the policy, it is about
//     this artifact and this manifest, and today is within its dates.
//   - Each attestor's newest word on the claim is the one that counts, so a
//     withdrawal cancels an earlier confirmation. Of two words from the same
//     day, the more cautious counts, whatever order they are read in.
//   - A confirmation counts only at a level the policy trusts that attestor
//     for, and never above the level the publisher states.
//   - One trusted attestor disputing the claim brings it down to asserted.
func EffectiveLevel(in *Input, m *doc.IndexedManifest, artifact doc.Artifact, claimID, stated string) Level {
	latest, levels := latestWords(in, m, artifact, claimID)
	out := Level{Any: "asserted", FirstHand: "asserted"}
	ids := make([]string, 0, len(latest))
	for id := range latest {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		w := latest[id]
		switch w.verdict {
		case "disputed":
			if out.Disputed == "" {
				out.Disputed = id
			}
		case "confirmed":
			if !contains(levels[id], w.level) {
				continue
			}
			l := w.level
			if rank[l] > rank[stated] {
				l = stated
			}
			if rank[l] > rank[out.Any] {
				out.Any = l
			}
			if w.basis == "first-hand" && rank[l] > rank[out.FirstHand] {
				out.FirstHand = l
			}
		}
	}
	if out.Disputed != "" {
		out.Any, out.FirstHand = "asserted", "asserted"
	}
	return out
}

// weight orders the statements one attestor makes about one claim on one day,
// so that the one that counts never depends on the order they are read in.
// The more cautious verdict wins: a dispute over a withdrawal over a
// confirmation. Between two confirmations, the higher level the attestor is
// trusted for wins, and at the same level first-hand wins over recorded.
// Two statements of equal weight have the same effect.
func weight(verdict, level, basis string, trustedFor []string) int {
	switch verdict {
	case "disputed":
		return 300
	case "withdrawn":
		return 200
	}
	n := 0
	if contains(trustedFor, level) {
		n = 10 * rank[level]
	}
	if basis == "first-hand" {
		n++
	}
	return n
}

func matches(pattern, capability string) bool {
	if prefix, ok := strings.CutSuffix(pattern, ".*"); ok {
		return strings.HasPrefix(capability, prefix+".")
	}
	return pattern == capability
}

// Evaluate checks the lockfile against the policy and returns what it found,
// failures first. The build passes when no finding is a Fail.
func Evaluate(in *Input) []Finding {
	var out []Finding
	add := func(s Severity, code, subject, format string, args ...any) {
		if s != "" {
			out = append(out, Finding{s, code, subject, fmt.Sprintf(format, args...)})
		}
	}
	trust := in.Policy.Trust

	if in.Lock.PolicyDigest != in.PolicyDigest {
		add(Fail, "policy-changed", "bricsen.lock",
			"the policy changed after the lockfile was written; resolve again")
	}
	if len(in.Policy.Attestors) == 0 {
		add(Warn, "no-attestors", "policy",
			"the policy trusts no attestors, so every claim counts as asserted")
	}

	index := map[[2]string]*doc.IndexedManifest{}
	for i := range in.Index {
		m := &in.Index[i]
		index[[2]string{m.Block.Name, m.Block.Version}] = m
	}

	for _, b := range in.Lock.Blocks {
		name := b.Name + " " + b.Version
		m := index[[2]string{b.Name, b.Version}]
		if m == nil {
			add(Fail, "unknown-block", name, "this block version is not in the index")
			continue
		}
		listed := false
		for _, a := range m.Artifacts {
			listed = listed || a == b.Artifact
		}
		if !listed {
			add(Fail, "artifact-not-listed", name, "the pinned artifact is not one the manifest lists")
		}
		if b.ManifestDigest != m.Digest {
			add(Fail, "manifest-changed", name,
				"the manifest is not the one that was pinned (pinned %s, found %s)", b.ManifestDigest, m.Digest)
			continue
		}

		// Where the files came from is asked apart from what they do. A
		// project that takes only what it can trust does not take files
		// that nothing ties to their publisher.
		// A signature by the publisher's build on the files alone shows
		// where the files came from. It does not show that the publisher
		// agrees with a description someone else wrote, so that is said.
		switch o := OriginOf(in, m, b.Artifact); {
		case !o.Shown:
			add(severity(trust, Fail, Warn, Warn), "origin-not-shown", name,
				"nothing signed shows that these files came from the publisher's repository: %s", o.Why)
		case o.Described == ByCurator:
			add(Warn, "described-by-curator", name,
				"%s signed the files, and attestor %q wrote this description of them. The publisher has not signed the description, so every claim in it is the attestor's account",
				o.Builder, o.Curator)
		}

		stated := map[string]string{}
		for _, c := range m.Claims {
			stated[c.ID] = c.Evidence
		}
		now := map[string]string{}       // what each claim relied on is worth today
		firstHand := map[string]string{} // the same, from first-hand work alone
		claims := map[string]*doc.Claim{}
		for i := range m.Claims {
			claims[m.Claims[i].ID] = &m.Claims[i]
		}
		for _, r := range b.ReliedOn {
			st, ok := stated[r.Claim]
			if !ok {
				add(Fail, "unknown-claim", name, "the lockfile relies on claim %q, which the manifest does not make", r.Claim)
				continue
			}
			l := EffectiveLevel(in, m, b.Artifact, r.Claim, st)
			now[r.Claim] = l.Any
			switch {
			case l.Disputed != "":
				add(severity(trust, Fail, Warn, Warn), "claim-disputed", name,
					"attestor %q disputes claim %q, which this project relies on", l.Disputed, r.Claim)
			case rank[l.Any] < rank[r.EffectiveLevel]:
				add(severity(trust, Fail, Warn, Warn), "claim-weakened", name,
					"claim %q was %s when pinned and is %s now", r.Claim, r.EffectiveLevel, l.Any)
			}
			firstHand[r.Claim] = l.FirstHand
			// An audit says nothing about code it did not look at. A claim
			// that rests on one says which code that was, and when it is
			// not this block's, the reader is told.
			if c := claims[r.Claim]; c.Evidence == "audited" {
				if msg := AuditGap(&m.Manifest, c); msg != "" {
					add(Warn, "audit-of-other-code", name, "claim %q is stated as audited, and %s", r.Claim, msg)
				}
			}
		}

		limits := map[string]bool{}
		for _, l := range m.Limitations {
			limits[l.ID] = true
		}
		acknowledged := map[string]bool{}
		for _, id := range b.AcknowledgedLimitations {
			acknowledged[id] = true
			if !limits[id] {
				add(Warn, "unknown-limitation", name, "the lockfile acknowledges limitation %q, which the manifest does not list", id)
			}
		}

		// What the project has to do itself. A proof says nothing once a
		// condition it rests on is broken, and nothing else will say so.
		// A condition can also be met by going through what another claim
		// is about, when the manifest names that claim for the condition and
		// the project relies on it too. The condition is then as sure as
		// that claim, so a weaker one is said out loud.
		relied, ensured := []string{}, map[[2]string]bool{}
		through := map[[2]string][]string{}
		for _, r := range b.ReliedOn {
			relied = append(relied, r.Claim)
			for _, id := range r.CallerEnsures {
				ensured[[2]string{r.Claim, id}] = true
			}
			for _, met := range r.MetBy {
				key := [2]string{r.Claim, met.Condition}
				through[key] = append(through[key], met.Claim)
			}
		}
		for _, d := range Duties(&m.Manifest, relied) {
			if d.Claims == nil {
				if !acknowledged[d.ID] {
					add(severity(trust, Fail, Warn, Warn), "hazard-not-acknowledged", name,
						"known hazard %q is not acknowledged in the lockfile: %s", d.ID, d.Sentence())
				}
				continue
			}
			var open []string
			for _, claim := range d.Claims {
				key := [2]string{claim, d.ID}
				// Every claim the lockfile names for the condition is looked
				// at, so a wrong one is reported wherever it stands in the list.
				met := false
				for _, other := range through[key] {
					_, reliedOn := now[other]
					if !contains(d.MetBy, other) || !reliedOn {
						add(Warn, "unknown-condition", name,
							"the lockfile says claim %q meets %q for claim %q, and the manifest does not name it for that, or the lockfile does not rely on it",
							other, d.ID, claim)
						continue
					}
					met = true
					if !ensured[key] && rank[now[other]] < rank[now[claim]] {
						add(Warn, "condition-met-by-weaker-claim", name,
							"claim %q is %s, and its condition %q is met by going through %s, which claim %q backs only as %s",
							claim, now[claim], d.ID, Subjects(&m.Manifest, other), other, now[other])
					}
				}
				if !ensured[key] && !met {
					open = append(open, claim)
				}
				delete(ensured, key)
				delete(through, key)
			}
			if len(open) > 0 {
				add(severity(trust, Fail, Warn, Warn), "condition-not-ensured", name,
					"%s only if the caller ensures %q, which nothing checks, and the lockfile does not say this project does: %s",
					holds(open), d.ID, d.Sentence())
			}
		}
		for _, r := range b.ReliedOn {
			for _, id := range r.CallerEnsures {
				if ensured[[2]string{r.Claim, id}] {
					add(Warn, "unknown-condition", name,
						"the lockfile says the project ensures %q for claim %q, which is not a condition of that claim left to the caller", id, r.Claim)
				}
			}
			for _, met := range r.MetBy {
				if _, left := through[[2]string{r.Claim, met.Condition}]; left {
					add(Warn, "unknown-condition", name,
						"the lockfile says claim %q meets %q for claim %q, which is not a condition of that claim left to the caller", met.Claim, met.Condition, r.Claim)
				}
			}
		}

		// A block's evidence under a rule is the best of the claims the
		// project relies on that are about the whole of a capability the
		// rule names. A block with several such capabilities is as good
		// under the rule as the weakest of them.
		for _, rule := range in.Policy.Require {
			for _, capability := range m.Block.Capabilities {
				if !matches(rule.Capability, capability) {
					continue
				}
				have, how := "asserted", ""
				for id, level := range now {
					if rule.Basis == "first-hand" {
						level = firstHand[id]
					}
					if c := claims[id]; c.Whole() && c.About(capability) && rank[level] > rank[have] {
						have = level
					}
				}
				if rule.Basis == "first-hand" {
					how = " first-hand"
				}
				if rank[have] < rank[rule.MinEvidence] {
					add(severity(trust, Fail, Warn, ""), "below-minimum", name,
						"the policy requires %s%s evidence for %s, and the claims relied on that cover the whole of %s reach %s",
						rule.MinEvidence, how, rule.Capability, capability, have)
					break
				}
			}
		}
	}

	for _, u := range in.Lock.Unvetted {
		excepted := false
		for _, e := range in.Policy.Exceptions {
			if e.Dependency == u.Dependency && (e.Expires == "" || e.Expires >= in.Today) {
				excepted = true
			}
		}
		name := u.Dependency + " " + u.Version
		if excepted {
			// A person allowed this one by name. Under trusted-only it is still worth a line.
			add(severity(trust, Warn, "", ""), "unvetted-excepted", name, "not a block; allowed by a policy exception")
		} else {
			add(severity(trust, Fail, Warn, ""), "unvetted", name, "not a block (%s)", u.Reason)
		}
	}

	sort.SliceStable(out, func(i, j int) bool { return out[i].Severity == Fail && out[j].Severity != Fail })
	return out
}

// Failed reports whether any finding fails the build.
func Failed(findings []Finding) bool {
	for _, f := range findings {
		if f.Severity == Fail {
			return true
		}
	}
	return false
}

// holds starts a sentence about claims that depend on something.
func holds(claims []string) string {
	if len(claims) == 1 {
		return fmt.Sprintf("claim %q holds", claims[0])
	}
	return fmt.Sprintf("claims %q hold", claims)
}

// Duty is something the code around a block has to do, which nothing checks
// for it: a known hazard of the block, or a condition that is left to the
// caller. Claims lists the claims a condition belongs to, and is nil for a
// hazard. Claims that state the same condition, by id and text and by the
// claims named as meeting it, share a duty.
type Duty struct {
	Claims     []string
	MetBy      []string // claims whose subjects see to a condition; nil for a hazard
	ID         string
	Text       string
	CallerMust string
}

// Sentence is the duty in the publisher's words.
func (d Duty) Sentence() string {
	text := strings.Join(strings.Fields(d.Text), " ")
	if d.CallerMust != "" {
		text += " The caller must: " + strings.Join(strings.Fields(d.CallerMust), " ")
	}
	return text
}

// Holds starts a sentence about the claims that depend on the duty.
func (d Duty) Holds() string { return holds(d.Claims) }

// Duties lists what a project takes on with a block when it relies on the
// given claims: every hazard, in the manifest's order, and then every
// condition of those claims that is left to the caller, in the order the
// manifest first states it.
func Duties(m *doc.Manifest, relied []string) []Duty {
	var out []Duty
	for _, l := range m.Limitations {
		if l.Kind == "hazard" {
			out = append(out, Duty{ID: l.ID, Text: l.Text, CallerMust: l.CallerMust})
		}
	}
	on := map[string]bool{}
	for _, id := range relied {
		on[id] = true
	}
	at := map[[3]string]int{}
	for _, c := range m.Claims {
		if !on[c.ID] {
			continue
		}
		for _, cond := range c.Conditions {
			if cond.Enforced != "caller" {
				continue
			}
			metBy := append([]string(nil), cond.MetBy...)
			sort.Strings(metBy)
			key := [3]string{cond.ID, cond.Text, strings.Join(metBy, "\n")}
			i, seen := at[key]
			if !seen {
				i = len(out)
				at[key] = i
				out = append(out, Duty{Claims: []string{}, MetBy: metBy, ID: cond.ID, Text: cond.Text})
			}
			out[i].Claims = append(out[i].Claims, c.ID)
		}
	}
	return out
}

// Subjects names what a claim is about, for a sentence: the functions,
// binaries or images a caller goes through.
func Subjects(m *doc.Manifest, claim string) string {
	for _, c := range m.Claims {
		if c.ID == claim {
			return strings.Join(c.Subjects, ", ")
		}
	}
	return ""
}

// Weaker reports whether evidence level a is below level b.
func Weaker(a, b string) bool { return rank[a] < rank[b] }

// AuditGap says what is missing between a claim stated as audited and this
// block's own code, or "" when one of its audits covers the block's version
// or commit.
func AuditGap(m *doc.Manifest, c *doc.Claim) string {
	if len(c.Review.Audits) == 0 {
		return "the manifest does not say which version any audit covered"
	}
	var covered []string
	for i := range c.Review.Audits {
		a := &c.Review.Audits[i]
		if a.CoversBlock(m) {
			return ""
		}
		what := a.Covers.Version
		if what == "" {
			what = "commit " + a.Covers.Commit
		}
		if a.To != "" {
			what += " (" + a.To + ")"
		}
		covered = append(covered, a.By+" audited "+what)
	}
	return fmt.Sprintf("no audit covers version %s: %s", m.Block.Version, strings.Join(covered, "; "))
}
