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
	// News is what has been signed since the index the lockfile was chosen
	// from. Only what takes something away is read from it: a block
	// withdrawn, a claim disputed or withdrawn. See TakesAway.
	News       []doc.Attestation
	Provenance []doc.Provenance
	Today      string // YYYY-MM-DD
}

var rank = map[string]int{"asserted": 0, "tested": 1, "fuzzed": 2, "audited": 3, "proven": 4}

// Level is what a claim is worth to one project.
type Level struct {
	Any       string // the highest level from any attestor the policy trusts
	FirstHand string // the same, counting only attestors who did the work themselves
	Disputed  string // the id of a trusted attestor who disputes the claim, if any
	// Withdrawn is true when the block's own publisher has withdrawn or
	// disputed the claim. That counts for every project: nobody has to
	// trust a publisher to believe it when it takes its own word back.
	Withdrawn bool
}

// ThePublisher stands where an attestor's id would for a word from the
// block's own publisher. It has a space in it, so no attestor's id can be
// the same.
const ThePublisher = "the publisher"

// ByPublisherBuild reports whether a statement was signed by a build of the
// repository the manifest names as its source, by the rule that decides
// whose build made a release's files: the certificate's own word for the
// source repository when it gives one, and otherwise a workflow of a known
// build service that sits in the repository.
func ByPublisherBuild(a *doc.Attestation, m *doc.IndexedManifest) bool {
	return builtIn(&doc.Provenance{
		Builder: struct{ Identity, Issuer string }{a.Signer.Identity, a.Signer.Issuer},
		Repo:    a.Signer.Repo,
	}, m.Source.Repo)
}

// TakesAway marks statements as news: signed after the index a project
// pinned, and read from somewhere newer. News may cost a block its standing
// and never adds to it. A word on the block as a whole counts as it would in
// the index, and so does a claim disputed or withdrawn. A confirmation gives
// no level; it only undoes what the same signer took away in the news before
// it, which leaves the index's own word standing. The statements given are
// not changed.
func TakesAway(news []doc.Attestation) []doc.Attestation {
	out := make([]doc.Attestation, 0, len(news))
	for _, a := range news {
		a.News = true
		out = append(out, a)
	}
	return out
}

// Withdrawal says that a block version is withdrawn, by whom and why.
type Withdrawal struct {
	// By is ThePublisher or the policy's id of a trusted attestor.
	By, Reason, See string
	// Source is the digest of the file that says so.
	Source string
}

// Withdrawn reports whether the block version is withdrawn today, and nil
// when it is not.
//
//   - A statement counts when it names this block and version, is issued by today,
//     and is signed by a build of the block's source repository or by an
//     attestor the policy trusts. Which artifact it names does not matter:
//     the word is on the block version.
//   - Of each signer, the newest word counts, so a later "restored" undoes a
//     withdrawal by the same signer and by nobody else. Of two words from
//     the same day, the withdrawal counts. Each workflow of the source
//     repository is a signer of its own here, whatever branch or tag it ran
//     from: any of them can withdraw the block, and only the workflow that
//     withdrew it can restore it.
//   - One signer whose word stands at "withdrawn" is enough. The publisher
//     is named before any attestor, and attestors in the order of their ids.
//
// A withdrawal does not lapse: the expires date of its statement is for the
// claims it confirms.
func Withdrawn(in *Input, m *doc.IndexedManifest) *Withdrawal {
	type said struct {
		w      Withdrawal
		gone   bool
		issued string
	}
	latest := map[string]said{}
	for i := range in.Attestations {
		a := &in.Attestations[i]
		p := &a.Predicate
		if p.Block == nil || p.Block.Name != m.Block.Name || p.Block.Version != m.Block.Version || p.Issued > in.Today {
			continue
		}
		// who is whose word this is, by is how that signer is named. Every
		// build of the source repository is named the publisher, and each
		// of its workflows speaks for itself: one workflow's "restored"
		// does not undo what another workflow withdrew.
		by, who := "", ""
		if ByPublisherBuild(a, m) {
			by, who = ThePublisher, ThePublisher+"\x00"+workflowOf(a.Signer.Identity)
		} else if t := attestorFor(in.Policy, a); t != nil {
			by, who = t.ID, t.ID
		} else {
			continue
		}
		// The reason is the signer's own text and goes into findings and
		// logs, so it is made one line: a line of its own in a build's log
		// can be read as a command by the service that runs the build.
		now := said{Withdrawal{by, oneLine(p.Block.Reason), oneLine(p.Block.See), a.Source}, p.Block.Verdict == "withdrawn", p.Issued}
		old, seen := latest[who]
		switch {
		case !seen || now.issued > old.issued:
			latest[who] = now
		case now.issued < old.issued:
		case now.gone && (!old.gone || now.w.Source < old.w.Source):
			latest[who] = now
		}
	}
	var ids []string
	for id, s := range latest {
		if s.gone {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := latest[ids[i]].w, latest[ids[j]].w
		if (a.By == ThePublisher) != (b.By == ThePublisher) {
			return a.By == ThePublisher
		}
		return ids[i] < ids[j]
	})
	w := latest[ids[0]].w
	return &w
}

// workflowOf is the workflow a build's identity names, without the branch
// or tag it ran from: a release runs from a tag of its own each time, and
// is the same workflow every time.
func workflowOf(identity string) string {
	if at := strings.LastIndex(identity, "@"); at >= 0 {
		return identity[:at]
	}
	return identity
}

// oneLine puts text on one line, with single spaces.
func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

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
	// news is set for a word that was signed after the pinned index.
	news bool
	// lapsed is set for a confirmation whose statement has expired.
	lapsed bool
}

// latestWords gives each trusted attestor's newest word on a claim, by
// attestor id, and the levels the policy trusts each attestor for. It is the
// one place that decides which attestations count, so that the level and the
// attestations recorded as backing it cannot disagree.
func latestWords(in *Input, m *doc.IndexedManifest, artifact doc.Artifact, claimID string) (map[string]word, map[string][]string) {
	// all is each signer's newest word, and held the same from the chosen
	// index alone, without the news. Each is kept twice: with every word,
	// and with only the words that still give something today.
	var all, held struct{ every, live map[string]word }
	all.every, all.live = map[string]word{}, map[string]word{}
	held.every, held.live = map[string]word{}, map[string]word{}
	levels := map[string][]string{}
	for i := range in.Attestations {
		a := &in.Attestations[i]
		p := &a.Predicate
		if !a.Subject.Is(artifact) || p.ManifestDigest != m.Digest || p.Issued > in.Today {
			continue
		}
		t := attestorFor(in.Policy, a)
		own := ByPublisherBuild(a, m)
		if t == nil && !own {
			continue
		}
		if t != nil {
			levels[t.ID] = t.Levels
		}
		for _, c := range p.Claims {
			if c.ID != claimID {
				continue
			}
			w := word{verdict: c.Verdict, level: c.Level, basis: p.Basis, issued: p.Issued, source: a.Source, news: a.News}
			// The expires date is for what a statement confirms. What it
			// takes back stays taken back.
			w.lapsed = c.Verdict == "confirmed" && p.Expires != "" && p.Expires < in.Today
			keep := func(id string, trustedFor []string) {
				newest(all.every, id, w, trustedFor)
				if !w.lapsed {
					newest(all.live, id, w, trustedFor)
				}
				if a.News {
					return
				}
				newest(held.every, id, w, trustedFor)
				if !w.lapsed {
					newest(held.live, id, w, trustedFor)
				}
			}
			// The publisher's word is also followed under a name of its
			// own, whether or not the policy trusts it, so that its
			// newest word is the one that counts there too.
			if own {
				keep(ThePublisher, nil)
			}
			if t != nil {
				keep(t.ID, t.Levels)
			}
		}
	}
	// A confirmation that has expired gives nothing, and it still was the
	// signer's newest word: what the signer took back before it stays
	// undone. An older confirmation that has not expired counts on, when
	// nothing was taken back after it.
	for _, m := range []struct{ every, live map[string]word }{all, held} {
		for id, w := range m.every {
			if !w.lapsed {
				continue
			}
			if v, ok := m.live[id]; ok && v.verdict == "confirmed" {
				m.every[id] = v
			}
		}
	}
	for id, w := range held.every {
		if w.lapsed {
			delete(held.every, id)
		}
	}
	latest := all.every
	for id, w := range latest {
		// News only takes away. A confirmation that arrives as news gives
		// no level, and it does undo what the same signer took away in
		// the news before it: what counts is then the index's own word.
		// So it is when the news is less cautious than the index, as when
		// a signer withdraws in the news a dispute the index holds.
		old, had := held.every[id]
		if w.news && (w.verdict == "confirmed" || (had && caution[old.verdict] > caution[w.verdict])) {
			if !had {
				delete(latest, id)
				continue
			}
			w = old
			latest[id] = w
		}
		// Under its own name the publisher only takes back. What its
		// confirmation is worth is the policy's to say, under the
		// attestor's id.
		if w.lapsed || (id == ThePublisher && w.verdict == "confirmed") {
			delete(latest, id)
		}
	}
	return latest, levels
}

// caution orders the verdicts by how much they take from a claim.
var caution = map[string]int{"confirmed": 0, "withdrawn": 1, "disputed": 2}

// newest keeps w as id's word when it is newer than the one held, or from
// the same day and weightier.
func newest(latest map[string]word, id string, w word, trustedFor []string) {
	old, seen := latest[id]
	if !seen || w.issued > old.issued {
		latest[id] = w
		return
	}
	if w.issued < old.issued {
		return
	}
	nw, ow := weight(w.verdict, w.level, w.basis, trustedFor), weight(old.verdict, old.level, old.basis, trustedFor)
	// Two statements of equal weight have the same effect, so the file
	// named for them is picked by digest, not by reading order.
	if nw > ow || (nw == ow && w.source < old.source) {
		latest[id] = w
	}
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
		if w.verdict == "disputed" || id == ThePublisher {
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
		if id == ThePublisher {
			// Only a word that takes the claim back is held under this name.
			out.Withdrawn = true
			continue
		}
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
	if out.Disputed != "" || out.Withdrawn {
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
	if len(in.News) > 0 {
		// What was signed since the pinned index counts where it takes
		// something away, as if it had been in the index.
		with := *in
		with.Attestations = append(append([]doc.Attestation(nil), in.Attestations...), TakesAway(in.News)...)
		with.News = nil
		in = &with
	}

	if in.Lock.PolicyDigest != in.PolicyDigest {
		add(Fail, "policy-changed", "bricsen.lock",
			"the policy changed after the lockfile was written, so its blocks were chosen under another one: run \"bricsen update\" with whichever of -policy, -lock, -index, -attestations, -unsigned-attestations, -trusted-root and -today this command was given, which makes every choice again under the policy as it is now and says what changed")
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

		// A withdrawal is about the block version, whatever the project
		// relies on in it. Only a project that takes anything goes on.
		if w := Withdrawn(in, m); w != nil {
			more := ""
			if w.See != "" {
				more = " See " + w.See
			}
			add(severity(trust, Fail, Fail, Warn), "block-withdrawn", name,
				"%s has withdrawn this block version: %s%s", byWhom(w.By), w.Reason, more)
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
				"nothing signed shows that these files came from the publisher's repository: %s. %s", o.Why, DescribedNote(o))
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
			case l.Withdrawn:
				add(severity(trust, Fail, Warn, Warn), "claim-withdrawn", name,
					"the publisher has taken back claim %q, which this project relies on", r.Claim)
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

// byWhom names who withdrew something, for a sentence.
func byWhom(by string) string {
	if by == ThePublisher {
		return "its publisher"
	}
	return fmt.Sprintf("attestor %q", by)
}

// ByWhom names who withdrew a block, for a sentence.
func (w *Withdrawal) ByWhom() string { return byWhom(w.By) }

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
