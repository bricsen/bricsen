// Package resolve chooses the block that answers a request. The choice is a
// pure function of the request, the policy, the index snapshot and the date,
// as spec/selection.md sets out: the same four always give the same block.
package resolve

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/bricsen/bricsen/internal/doc"
	"github.com/bricsen/bricsen/internal/gate"
)

var rank = map[string]int{"asserted": 0, "tested": 1, "fuzzed": 2, "audited": 3, "proven": 4}

// Snapshot identifies everything a choice can depend on in the index: every
// manifest and every attestation file offered, whether or not it verifies.
// It is the sha256 of one line per file, "manifest DIGEST",
// "signed-attestation DIGEST" or "unsigned-attestation DIGEST", sorted,
// without repeats, each ended by a newline. How an attestation was offered is
// part of its line, because the same bytes count when read unsigned and are
// refused when read as a signed bundle.
func Snapshot(manifestDigests, signedDigests, unsignedDigests []string) string {
	seen := map[string]bool{}
	var lines []string
	add := func(kind string, digests []string) {
		for _, d := range digests {
			line := kind + " " + d
			if !seen[line] {
				seen[line] = true
				lines = append(lines, line)
			}
		}
	}
	add("manifest", manifestDigests)
	add("signed-attestation", signedDigests)
	add("unsigned-attestation", unsignedDigests)
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n") + "\n"))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Accepted identifies the signed files of a snapshot that verified: the
// sha256 of one line per file, "accepted DIGEST", sorted, without repeats,
// each ended by a newline. The snapshot says which files were offered. This
// says which of them counted, which depends on the trusted root they were
// checked against and so can differ between two runs with one snapshot.
func Accepted(signedDigests []string) string {
	seen := map[string]bool{}
	var lines []string
	for _, d := range signedDigests {
		if line := "accepted " + d; !seen[line] {
			seen[line] = true
			lines = append(lines, line)
		}
	}
	sort.Strings(lines)
	var text strings.Builder
	for _, line := range lines {
		text.WriteString(line + "\n")
	}
	sum := sha256.Sum256([]byte(text.String()))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// The versions of the selection rule. A lockfile entry records the one that
// chose it, and verify replays the entry by that one, so that a change to
// the rule never turns an entry that was right into a mismatch.
const (
	// RuleWithoutOrigin is the rule before origin was part of it: under
	// trusted-only it could choose a block whose origin is not shown. An
	// entry that records no rule was chosen by it.
	RuleWithoutOrigin = 1
	// Rule is the rule of spec/selection.md as it stands.
	Rule = 2
)

// Candidate is one block version that answers the request, with everything
// its place in the order rests on.
type Candidate struct {
	Block *doc.IndexedManifest
	// Artifact is the one the levels were worked out for.
	Artifact doc.Artifact
	// Meets is true when the block passes every policy rule for its
	// capabilities and no trusted attestor disputes any of its claims.
	Meets bool
	// Why says what Meets is false for.
	Why string
	// Preferred is the block's place in the policy's prefer list, or -1.
	Preferred int
	// Trusted and FirstHand are the levels a trusted attestor backs for what
	// was asked: for each capability of the request, the best level among
	// the claims about the whole of it, and of those the lowest.
	Trusted, FirstHand string
	// Stated is the same from the levels the publisher states.
	Stated string
	// Part is the best level a trusted attestor backs among the claims
	// that are about one part only of a capability asked for.
	Part string
	// Extra counts the capabilities the block has beyond the request.
	Extra int
	// Levels holds each claim's effective level, and FirstHandLevels the
	// level it has from first-hand work alone.
	Levels, FirstHandLevels map[string]string
}

// Ref is the candidate as NAME@VERSION.
func (c *Candidate) Ref() string { return c.Block.Block.Name + "@" + c.Block.Block.Version }

// Excluded is a block that offers the capabilities and still cannot be chosen.
type Excluded struct {
	Ref string
	Why string
}

// Result is the outcome of one request.
type Result struct {
	// Ranked holds every block that can be chosen, best first. Chosen is
	// Ranked[0], and it is nil when nothing qualifies: there is no fallback.
	Ranked   []Candidate
	Excluded []Excluded
}

// Chosen is the block the rule picks, or nil.
func (r *Result) Chosen() *Candidate {
	if len(r.Ranked) == 0 {
		return nil
	}
	return &r.Ranked[0]
}

func subset(want, have []string) bool {
	set := map[string]bool{}
	for _, h := range have {
		set[h] = true
	}
	for _, w := range want {
		if !set[w] {
			return false
		}
	}
	return true
}

func overlap(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}

func matches(pattern, capability string) bool {
	if prefix, ok := strings.CutSuffix(pattern, ".*"); ok {
		return strings.HasPrefix(capability, prefix+".")
	}
	return pattern == capability
}

// Select ranks the blocks that answer the request by the rule as it stands.
// in.Today is the day the choice is made for; in.Lock is not read.
func Select(in *gate.Input, req doc.Request) Result { return SelectBy(Rule, in, req) }

// SelectBy ranks them by one version of the rule, for replaying a choice
// that an earlier version made.
func SelectBy(rule int, in *gate.Input, req doc.Request) Result {
	var res Result
	prefer := map[string]int{}
	for i, name := range in.Policy.Prefer {
		prefer[name] = i
	}
	for i := range in.Index {
		m := &in.Index[i]
		b := &m.Block
		// Step 1: the block must do everything asked, in the form asked.
		if !subset(req.Capabilities, b.Capabilities) {
			continue
		}
		if len(req.Languages) > 0 && !overlap(req.Languages, b.Languages) {
			continue
		}
		if !subset(req.Targets, b.Deployment.Targets) {
			continue
		}
		if req.Kind != "" && req.Kind != b.Kind {
			continue
		}
		c := Candidate{Block: m, Preferred: -1, Trusted: "asserted", FirstHand: "asserted", Stated: "asserted",
			Extra: len(b.Capabilities) - len(req.Capabilities), Levels: map[string]string{}, FirstHandLevels: map[string]string{}}
		if p, ok := prefer[b.Name]; ok {
			c.Preferred = p
		}
		ref := c.Ref()
		// Step 2: what can never be chosen.
		if b.Maturity == "deprecated" {
			res.Excluded = append(res.Excluded, Excluded{ref, "its publisher has deprecated it"})
			continue
		}
		if w := gate.Withdrawn(in, m); w != nil {
			res.Excluded = append(res.Excluded, Excluded{ref, w.ByWhom() + " has withdrawn it: " + w.Reason})
			continue
		}
		pinned := false
		for _, a := range m.Artifacts {
			if a.Pin() != "" {
				c.Artifact, pinned = a, true
				break
			}
		}
		if !pinned {
			res.Excluded = append(res.Excluded, Excluded{ref, "it lists no artifact pinned by a commit or a digest"})
			continue
		}

		// Step 3: what the block's claims are worth to this project.
		disputed := ""
		c.Part = "asserted"
		for j := range m.Claims {
			claim := &m.Claims[j]
			l := gate.EffectiveLevel(in, m, c.Artifact, claim.ID, claim.Evidence)
			c.Levels[claim.ID] = l.Any
			c.FirstHandLevels[claim.ID] = l.FirstHand
			if l.Withdrawn && disputed == "" {
				disputed = fmt.Sprintf("its publisher has taken back its claim %q", claim.ID)
			}
			if l.Disputed != "" && disputed == "" {
				disputed = fmt.Sprintf("attestor %q disputes its claim %q", l.Disputed, claim.ID)
			}
			if !claim.Whole() && rank[l.Any] > rank[c.Part] {
				for _, capability := range req.Capabilities {
					if claim.About(capability) {
						c.Part = l.Any
					}
				}
			}
		}
		// A block is as good for a request as for the capability it covers
		// least well, and only a claim about the whole of a capability says
		// how well that is.
		c.Trusted, c.FirstHand, c.Stated = "", "", ""
		for _, capability := range req.Capabilities {
			t, f, s := c.For(capability)
			if c.Trusted == "" || rank[t] < rank[c.Trusted] {
				c.Trusted = t
			}
			if c.FirstHand == "" || rank[f] < rank[c.FirstHand] {
				c.FirstHand = f
			}
			if c.Stated == "" || rank[s] < rank[c.Stated] {
				c.Stated = s
			}
		}
		if len(req.Capabilities) == 0 {
			c.Trusted, c.FirstHand, c.Stated = "asserted", "asserted", "asserted"
		}
		c.Meets, c.Why = true, ""
		switch {
		case disputed != "":
			c.Meets, c.Why = false, disputed
		default:
		rules:
			for _, rule := range in.Policy.Require {
				for _, capability := range b.Capabilities {
					if !matches(rule.Capability, capability) {
						continue
					}
					have, first, _ := c.For(capability)
					how := ""
					if rule.Basis == "first-hand" {
						have, how = first, " first-hand"
					}
					if rank[have] < rank[rule.MinEvidence] {
						c.Meets = false
						c.Why = fmt.Sprintf("the policy requires %s%s evidence for %s, and trusted attestors back %s for the whole of %s",
							rule.MinEvidence, how, rule.Capability, have, capability)
						break rules
					}
				}
			}
		}
		// Under trusted-only a block is chosen only if it meets the policy
		// and a trusted attestor backs at least one of its claims.
		if in.Policy.Trust == "trusted-only" {
			if c.Meets && c.Trusted == "asserted" {
				c.Meets, c.Why = false, "no trusted attestor backs a claim about the whole of what was asked"
			}
			// Nor is it chosen when nothing signed ties its files to its
			// publisher: verify fails such a block under this level, so
			// choosing it would write a lockfile that can never pass.
			if c.Meets && rule > RuleWithoutOrigin {
				if o := gate.OriginOf(in, m, c.Artifact); !o.Shown {
					c.Meets, c.Why = false, "nothing signed shows that its files came from its publisher's repository: "+o.Why
				}
			}
			if !c.Meets {
				res.Excluded = append(res.Excluded, Excluded{ref, c.Why})
				continue
			}
		}
		res.Ranked = append(res.Ranked, c)
	}

	// Step 4: the order. Each line decides only when all the lines above tie.
	sort.SliceStable(res.Ranked, func(i, j int) bool {
		a, b := &res.Ranked[i], &res.Ranked[j]
		if a.Meets != b.Meets {
			return a.Meets
		}
		if (a.Preferred >= 0) != (b.Preferred >= 0) {
			return a.Preferred >= 0
		}
		if a.Preferred != b.Preferred {
			return a.Preferred < b.Preferred
		}
		if a.Trusted != b.Trusted {
			return rank[a.Trusted] > rank[b.Trusted]
		}
		if a.FirstHand != b.FirstHand {
			return rank[a.FirstHand] > rank[b.FirstHand]
		}
		if a.Stated != b.Stated {
			return rank[a.Stated] > rank[b.Stated]
		}
		if a.Part != b.Part {
			return rank[a.Part] > rank[b.Part]
		}
		if am, bm := a.Block.Block.Maturity == "released", b.Block.Block.Maturity == "released"; am != bm {
			return am
		}
		if a.Extra != b.Extra {
			return a.Extra < b.Extra
		}
		if a.Block.Block.Name != b.Block.Block.Name {
			return a.Block.Block.Name < b.Block.Block.Name
		}
		return NewerVersion(a.Block.Block.Version, b.Block.Block.Version)
	})
	sort.SliceStable(res.Excluded, func(i, j int) bool { return res.Excluded[i].Ref < res.Excluded[j].Ref })
	return res
}

// number reports whether s is a number as Semantic Versioning writes one:
// digits only, with no leading zero.
func number(s string) bool {
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// identifiers splits the dotted text after a "-" or a "+". Each part must be
// made of letters, digits and hyphens, and a part of digits alone must be a
// number when numbers is set, as pre-release parts must.
func identifiers(text string, numbers bool) ([]string, bool) {
	parts := strings.Split(text, ".")
	for _, p := range parts {
		if p == "" {
			return nil, false
		}
		digits := true
		for i := 0; i < len(p); i++ {
			c := p[i]
			switch {
			case c >= '0' && c <= '9':
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '-':
				digits = false
			default:
				return nil, false
			}
		}
		if numbers && digits && !number(p) {
			return nil, false
		}
	}
	return parts, true
}

// compareNumbers compares two numbers of any size. Neither has a leading
// zero, so the longer is the greater.
func compareNumbers(a, b string) int {
	if len(a) != len(b) {
		if len(a) > len(b) {
			return 1
		}
		return -1
	}
	return strings.Compare(a, b)
}

// semver splits MAJOR.MINOR.PATCH[-PRE][+BUILD] as Semantic Versioning 2.0.0
// defines it. ok is false for anything else. The numbers stay as text, so
// that no size is too large to compare.
func semver(v string) (core [3]string, pre []string, ok bool) {
	v, build, hasBuild := strings.Cut(v, "+")
	if hasBuild {
		if _, ok := identifiers(build, false); !ok {
			return core, nil, false
		}
	}
	main, preText, hasPre := strings.Cut(v, "-")
	parts := strings.Split(main, ".")
	if len(parts) != 3 {
		return core, nil, false
	}
	for i, p := range parts {
		if !number(p) {
			return core, nil, false
		}
		core[i] = p
	}
	if hasPre {
		if pre, ok = identifiers(preText, true); !ok {
			return core, nil, false
		}
	}
	return core, pre, true
}

// NewerVersion reports whether version a comes before version b in the
// order, which puts the newest first. Versions that follow Semantic
// Versioning 2.0.0 compare by its precedence and come before versions that
// do not. Whatever is still tied, such as two versions that differ only in
// build metadata, compares as plain bytes, the greater first.
func NewerVersion(a, b string) bool {
	ac, ap, aok := semver(a)
	bc, bp, bok := semver(b)
	if aok != bok {
		return aok
	}
	if aok {
		for i := range ac {
			if c := compareNumbers(ac[i], bc[i]); c != 0 {
				return c > 0
			}
		}
		if c := comparePre(ap, bp); c != 0 {
			return c > 0
		}
	}
	return a > b
}

// comparePre compares pre-release parts as Semantic Versioning does: no
// pre-release is newer than any, numbers compare as numbers and sort below
// words, and a longer list is newer when the shared part is equal.
func comparePre(a, b []string) int {
	switch {
	case len(a) == 0 && len(b) == 0:
		return 0
	case len(a) == 0:
		return 1
	case len(b) == 0:
		return -1
	}
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] == b[i] {
			continue
		}
		an, bn := number(a[i]), number(b[i])
		switch {
		case an && bn:
			return compareNumbers(a[i], b[i])
		case an:
			return -1
		case bn:
			return 1
		case a[i] > b[i]:
			return 1
		default:
			return -1
		}
	}
	switch {
	case len(a) > len(b):
		return 1
	case len(a) < len(b):
		return -1
	}
	return 0
}

// For gives what the block is worth for one capability: the best level a
// trusted attestor backs among the claims about the whole of it, the same
// from first-hand work alone, and the best level the publisher states.
func (c *Candidate) For(capability string) (trusted, firstHand, stated string) {
	trusted, firstHand, stated = "asserted", "asserted", "asserted"
	for i := range c.Block.Claims {
		claim := &c.Block.Claims[i]
		if !claim.Whole() || !claim.About(capability) {
			continue
		}
		if l := c.Levels[claim.ID]; rank[l] > rank[trusted] {
			trusted = l
		}
		if l := c.FirstHandLevels[claim.ID]; rank[l] > rank[firstHand] {
			firstHand = l
		}
		if rank[claim.Evidence] > rank[stated] {
			stated = claim.Evidence
		}
	}
	return trusted, firstHand, stated
}

// Entry builds the lockfile entry for a candidate. It relies on the claims
// that earned the block its place. For each capability asked for, and each
// capability of the block that a policy rule names, those are the claims
// about the whole of it at its best trusted level and at its best
// first-hand level, which can be different claims, or, when no trusted
// attestor backs any, those at the publisher's best stated level. Relying
// on all of them is what lets verify find again every level the policy was
// checked against.
func Entry(in *gate.Input, c *Candidate, req doc.Request, snapshot string) map[string]any {
	m := c.Block
	counted := append([]string(nil), req.Capabilities...)
	for _, capability := range m.Block.Capabilities {
		for _, rule := range in.Policy.Require {
			if matches(rule.Capability, capability) {
				counted = append(counted, capability)
				break
			}
		}
	}
	earned := map[string]bool{}
	for _, capability := range counted {
		trusted, firstHand, stated := c.For(capability)
		for i := range m.Claims {
			claim := &m.Claims[i]
			if !claim.Whole() || !claim.About(capability) {
				continue
			}
			if trusted == "asserted" {
				earned[claim.ID] = earned[claim.ID] || claim.Evidence == stated
				continue
			}
			earned[claim.ID] = earned[claim.ID] || c.Levels[claim.ID] == trusted ||
				(firstHand != "asserted" && c.FirstHandLevels[claim.ID] == firstHand)
		}
	}
	// Never nil: a block chosen with no claim about the whole of what was
	// asked relies on none, and the lockfile says so with an empty list.
	relied := []any{}
	for _, claim := range m.Claims {
		if earned[claim.ID] {
			relied = append(relied, Relied(in, c, claim.ID))
		}
	}
	return map[string]any{
		"name":            m.Block.Name,
		"version":         m.Block.Version,
		"artifact":        c.Artifact,
		"manifest_digest": m.Digest,
		"relied_on":       relied,
		"selection":       map[string]any{"request": req, "rule": Rule, "index": snapshot, "date": in.Today},
	}
}

// Relied is the lockfile's record of relying on one claim of a candidate:
// what the claim is worth today, and the attestations that level rests on.
func Relied(in *gate.Input, c *Candidate, claim string) map[string]any {
	level := c.Levels[claim]
	if level == "" {
		level = "asserted"
	}
	backing := []any{}
	if level != "asserted" {
		for _, source := range gate.Backing(in, c.Block, c.Artifact, claim) {
			backing = append(backing, source)
		}
	}
	return map[string]any{"claim": claim, "effective_level": level, "attestations": backing}
}

// Replay checks the selection records in a lockfile. Every record is
// reported when it is missing or holds an override, and when it was made
// from another index snapshot than the one at hand: such a choice cannot be
// replayed, which fails under trusted-only and warns under the other levels.
// A record made from the index snapshot at hand is replayed, on the day it was made, and the
// build fails when the rule gives a different block than the record says.
// It returns its findings and how many records it could replay.
//
// Each record is replayed by the version of the rule that made it. accepted
// is Accepted for the signed files as this run read them. Only this run's
// own reading decides: what the record says was accepted then is never a
// reason to pass, and is used only to say why two runs can differ.
func Replay(in *gate.Input, snapshot, accepted string) ([]gate.Finding, int) {
	return ReplayFrom(in, snapshot, accepted, "")
}

// ReplayFrom is Replay for a run that read everything from one registry
// index: pinned names it by its digest, and is empty for any other run.
//
// A record that names that same index as its source was made from exactly
// what this run read, so its snapshot must be this run's. When it is not,
// bricsen did not write the record from that index, and the build fails:
// otherwise a lockfile could name any block of the index and keep the
// choice from being replayed by stating a snapshot of its own.
func ReplayFrom(in *gate.Input, snapshot, accepted, pinned string) ([]gate.Finding, int) {
	var out []gate.Finding
	replayed := 0
	for _, b := range in.Lock.Blocks {
		name := b.Name + " " + b.Version
		sel := b.Selection
		if sel == nil {
			out = append(out, gate.Finding{Severity: unreplayed(in), Code: "no-selection-record", Subject: name,
				Message: "the lockfile does not say how this block was chosen, so the choice cannot be replayed: choose it with \"bricsen resolve -lock\""})
			continue
		}
		if sel.Override != nil {
			out = append(out, gate.Finding{Severity: gate.Warn, Code: "selection-overridden", Subject: name,
				Message: fmt.Sprintf("chosen by hand instead of %s: %s", sel.Override.InsteadOf, sel.Override.Reason)})
		}
		// A rule this tool does not know is refused whatever snapshot the
		// record names: the tool cannot say what that rule would choose.
		by := sel.Rule
		if by == 0 {
			by = RuleWithoutOrigin
		}
		if by > Rule {
			out = append(out, gate.Finding{Severity: gate.Fail, Code: "selection-rule-unknown", Subject: name,
				Message: fmt.Sprintf("this block was chosen by version %d of the selection rule, and this bricsen knows it up to version %d. Verify with a newer bricsen", by, Rule)})
			continue
		}
		if sel.Index != snapshot {
			if d := digestOf(pinned); d != "" && digestOf(sel.Source) == d {
				out = append(out, gate.Finding{Severity: gate.Fail, Code: "selection-record-altered", Subject: name,
					Message: fmt.Sprintf("the lockfile says this block was chosen from the index %s, whose snapshot is %s, and it records the snapshot %s. "+
						"bricsen did not write this record from that index, so the choice cannot be replayed: choose the block again with \"bricsen resolve -lock\"",
						pinned, snapshot, sel.Index)})
				continue
			}
			// Nothing shows that the rule chose this block, so it is not
			// taken on the lockfile's word.
			out = append(out, gate.Finding{Severity: unreplayed(in), Code: "selection-not-replayed", Subject: name,
				Message: fmt.Sprintf("this block was chosen from the index snapshot %s, and the index read here is %s, so the choice cannot be replayed. "+
					"Check against the index it was chosen from, or make the choice again from this one with \"bricsen update\"", sel.Index, snapshot)})
			continue
		}
		replayed++
		then := *in
		then.Today = sel.Date
		rule := "nothing"
		again := SelectBy(by, &then, sel.Request)
		// Two runs with one snapshot can still differ in which signed files
		// they accept. When they do, the mismatch is said to come from that.
		differs := ""
		if sel.Accepted != "" && sel.Accepted != accepted {
			differs = ". This run and the run that chose do not accept the same signed files of this index, so they can rank blocks differently: check both with the same Sigstore trusted root, and see the files this run ignored"
		}
		if c := again.Chosen(); c != nil {
			rule = c.Ref()
		}
		locked := b.Name + "@" + b.Version
		choosable := false
		for i := range again.Ranked {
			choosable = choosable || again.Ranked[i].Ref() == locked
		}
		why := ""
		switch {
		case sel.Override != nil && !choosable:
			why = "the override takes a block that cannot be chosen for this request"
		case sel.Override != nil && sel.Override.InsteadOf != rule:
			why = fmt.Sprintf("the override says the rule chose %s, and it chose %s", sel.Override.InsteadOf, rule)
		case sel.Override != nil && locked == rule:
			why = "the lockfile records an override, and the rule chose this block anyway"
		case sel.Override == nil && locked != rule:
			why = fmt.Sprintf("the rule chose %s for this request, and no override is recorded", rule)
		}
		if why != "" {
			out = append(out, gate.Finding{Severity: gate.Fail, Code: "selection-mismatch", Subject: name, Message: why + differs})
		}
	}
	return out, replayed
}

// digestOf is the digest a registry reference pins, or "" when it pins none.
func digestOf(ref string) string {
	_, digest, found := strings.Cut(ref, "@")
	if !found {
		return ""
	}
	return digest
}

// unreplayed is what a choice that cannot be replayed does to the build.
// The rule is what keeps a block from being put in a lockfile by hand with
// no reason given, so a project that takes only what it can trust does not
// take such a choice. Under the other levels it is a warning.
func unreplayed(in *gate.Input) gate.Severity {
	if in.Policy.Trust == "trusted-only" {
		return gate.Fail
	}
	return gate.Warn
}
