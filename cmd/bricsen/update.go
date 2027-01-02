package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/bricsen/bricsen/internal/doc"
	"github.com/bricsen/bricsen/internal/gate"
	"github.com/bricsen/bricsen/internal/registry"
)

// updateCmd makes every choice in a lockfile again, from the index and
// under the policy it is given, and says what that changes for each block.
// It returns 0 when the lockfile is as the index and the policy now have
// it, 1 when a choice needs a person and the lockfile was left alone, and 2
// when it could not run.
//
// What a project accepted about a block, its hazards and the conditions
// left to the caller, was accepted for that block as it was. It is kept
// only when the block is the very same: the same manifest and the same
// files. For any other block it is dropped and listed, to be accepted again
// by someone who has read what the block says now.
func updateCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bricsen update", flag.ContinueOnError)
	fs.SetOutput(stderr)
	policyPath := fs.String("policy", "bricsen.policy.yaml", "the project's policy")
	lockPath := fs.String("lock", "bricsen.lock", "the project's lockfile")
	indexDir := fs.String("index", "", indexUsage+
		" (default: the newest index at the registry name the lockfile's blocks were chosen from)")
	signedDir := fs.String("attestations", "",
		"read signed attestations (*.sigstore.json bundles) from this folder and check their signatures")
	rootPath := fs.String("trusted-root", "", "a Sigstore trusted root file (default: fetch the public Sigstore root)")
	unsignedDir := fs.String("unsigned-attestations", "",
		"read attestations from plain YAML files in this folder, WITHOUT checking who signed them")
	today := fs.String("today", "", "the date to choose for, as YYYY-MM-DD (default: today, UTC)")
	dryRun := fs.Bool("dry-run", false, "say what would change, and leave the lockfile as it is")
	var drop list
	fs.Var(&drop, "drop", "leave this block out of the updated lockfile, by its name, to choose it by hand afterwards (repeatable)")
	if code := parse(fs, args, stderr); code >= 0 {
		return code
	}
	// From here on every message is one line, whatever text it quotes.
	stdout, stderr = eachLine{stdout}, eachLine{stderr}
	fail := func(v ...any) int {
		fmt.Fprintln(stderr, append([]any{"bricsen update:"}, v...)...)
		return 2
	}
	// The flags that say what to read, for the commands the report suggests.
	// A suggested command that read another policy or other attestations
	// would not be about the choice this report describes.
	var common string
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "policy", "attestations", "trusted-root", "unsigned-attestations", "today":
			common += " -" + f.Name + " " + quote(f.Value.String())
		}
	})
	if *today == "" {
		*today = time.Now().UTC().Format("2006-01-02")
	} else if _, err := time.Parse("2006-01-02", *today); err != nil {
		return fail("-today must look like 2027-01-31")
	}

	// The lockfile is read twice over: as the gate reads it, and as plain
	// values, so that an entry that does not change is written back whole.
	raw, err := os.ReadFile(*lockPath)
	if err != nil {
		return fail(err)
	}
	parsed, err := doc.Parse(raw)
	if err != nil {
		return fail(*lockPath+":", err)
	}
	if err := doc.Validate(doc.LockSchema, parsed); err != nil {
		return fail(*lockPath, "is not a lockfile:", err)
	}
	lock, err := doc.LoadLock(*lockPath)
	if err != nil {
		return fail(err)
	}
	plain := parsed.(map[string]any)
	entries, _ := plain["blocks"].([]any)
	if len(entries) != len(lock.Blocks) {
		return fail(*lockPath, "changed while it was being read")
	}

	if *indexDir == "" {
		// The lockfile pins the index its blocks came from. The same name
		// with no digest is whatever that registry serves today.
		// Blocks chosen from different snapshots under one name all move
		// to what that name serves now.
		names := map[string]bool{}
		for _, b := range lock.Blocks {
			if b.Selection == nil || b.Selection.Source == "" {
				continue
			}
			_, source, err := registry.Pinned(b.Selection.Source)
			if err != nil {
				return fail(b.Name+" "+b.Version+":", err)
			}
			name, _, _ := strings.Cut(source, "@")
			names[name] = true
		}
		var all []string
		for name := range names {
			all = append(all, name)
		}
		sort.Strings(all)
		switch len(all) {
		case 0:
			return fail("-index is required, since the lockfile names no registry index: " +
				"give a folder, or oci://REGISTRY/NAME for an index in a registry")
		case 1:
			*indexDir = registry.Scheme + all[0]
		default:
			return fail("the lockfile's blocks were chosen from indexes under " + strings.Join(all, " and ") +
				", so name the one to move to with -index")
		}
	}
	w, err := loadWorld(sources{policy: *policyPath, index: *indexDir, signed: *signedDir, root: *rootPath, unsigned: *unsignedDir}, *today, stderr)
	if err != nil {
		return fail(err)
	}

	before := earlier{byDigest: map[string]*doc.Manifest{}, fetched: map[string]bool{}}
	before.add(w.in.Index)
	wasPolicy, _ := plain["policy_digest"].(string)
	fmt.Fprintf(stdout, "index snapshot %s, chosen for %s under %s\n", w.snapshot, *today, w.in.Policy.Trust)
	if wasPolicy != w.in.PolicyDigest {
		fmt.Fprintf(stdout, "the policy changed: %s was %s\n", w.in.PolicyDigest, wasPolicy)
	}

	// What a person runs next to decide or to accept. It names the index
	// this report is about: until the lockfile is written it names the old one.
	target := *indexDir
	if w.pinned != "" {
		target = registry.Scheme + w.pinned
	}
	common = " -lock " + quote(*lockPath) + " -index " + quote(target) + common
	dropped := map[string]bool{}
	for _, name := range drop {
		dropped[name] = false
	}
	// An empty list, not none: a lockfile may hold no blocks.
	blocks := []any{}
	changed, stuck, left := 0, 0, 0
	names := map[string]string{}
	for i := range lock.Blocks {
		old, oldPlain := &lock.Blocks[i], entries[i].(map[string]any)
		if _, out := dropped[old.Name]; out {
			dropped[old.Name] = true
			left++
			fmt.Fprintf(stdout, "%s %s: left out, as -drop says. Choose it again with \"bricsen resolve -lock\".\n", old.Name, old.Version)
			continue
		}
		m := move(w, old, oldPlain, before.manifest(old, stderr), suggested{
			resolve: "bricsen resolve" + common,
			drop:    "bricsen update" + common + dropFlags(drop) + " -drop " + quote(old.Name),
		}, wasPolicy != w.in.PolicyDigest)
		if m.err != "" {
			return fail(old.Name+" "+old.Version+":", m.err)
		}
		for _, line := range m.report {
			fmt.Fprintln(stdout, line)
		}
		switch {
		case m.stuck:
			stuck++
			continue
		case m.changed:
			changed++
		}
		name, _ := m.entry["name"].(string)
		// The mark that a block is installed elsewhere goes with the block
		// and not with the request, so another block starts without it.
		if mark, _ := oldPlain["installed_elsewhere"].(map[string]any); mark != nil {
			if name != old.Name {
				fmt.Fprintf(stdout, "%s %s was marked as installed elsewhere (%q). %s takes its place without the mark: "+
					"set it with \"bricsen resolve -lock\" and -installed-elsewhere if it is installed elsewhere too.\n",
					old.Name, old.Version, mark["reason"], name)
			}
		}
		if other, taken := names[name]; taken {
			fmt.Fprintf(stdout, "%s is now the choice for two requests (the one %s was locked for, and the one %s was). "+
				"A lockfile holds a block once, so leave one of the two out with -drop.\n",
				name, other, old.Name+" "+old.Version)
			stuck++
			continue
		}
		names[name] = old.Name + " " + old.Version
		blocks = append(blocks, m.entry)
	}

	for _, name := range drop {
		if !dropped[name] {
			return fail("-drop " + name + ": the lockfile holds no block by that name")
		}
	}
	changed += left
	switch {
	case stuck > 0:
		fmt.Fprintf(stderr, "bricsen update: %d block(s) need a decision, so %s was left as it is\n", stuck, *lockPath)
		return 1
	case changed == 0 && wasPolicy == w.in.PolicyDigest:
		fmt.Fprintf(stderr, "nothing to change in %s\n", *lockPath)
		return 0
	case *dryRun:
		fmt.Fprintf(stderr, "%d block(s) would change in %s. Nothing was written.\n", changed, *lockPath)
		return 0
	}
	if err := saveLock(*lockPath, w.in.PolicyDigest, blocks, plain["unvetted"]); err != nil {
		return fail(err)
	}
	fmt.Fprintf(stderr, "updated %s: %d block(s) changed or left out, %d kept in all\n", *lockPath, changed, len(blocks))
	return 0
}

// earlier finds the manifest a lockfile entry was made from, so that what a
// block said then can be set beside what it says now. It looks in the index
// being moved to and in the registry index the entry names. Finding none is
// not an error: the report then says the old words are not at hand.
type earlier struct {
	byDigest map[string]*doc.Manifest
	fetched  map[string]bool
}

func (e *earlier) add(index []doc.IndexedManifest) {
	for i := range index {
		e.byDigest[index[i].Digest] = &index[i].Manifest
	}
}

func (e *earlier) manifest(b *doc.LockedBlock, notes io.Writer) *doc.Manifest {
	if m := e.byDigest[b.ManifestDigest]; m != nil {
		return m
	}
	if b.Selection == nil || b.Selection.Source == "" || e.fetched[b.Selection.Source] {
		return nil
	}
	e.fetched[b.Selection.Source] = true
	at, err := locate(registry.Scheme+b.Selection.Source, "", "", io.Discard)
	if err == nil {
		var index []doc.IndexedManifest
		if index, err = doc.LoadIndex(at.index); err == nil {
			e.add(index)
		}
	}
	if err != nil {
		fmt.Fprintf(notes, "note: the index %s could not be read, so the report cannot compare with what its blocks said: %v\n",
			b.Selection.Source, err)
	}
	return e.byDigest[b.ManifestDigest]
}

// moved is what became of one lockfile entry.
type moved struct {
	// entry is what the lockfile holds for the request from now on.
	entry   map[string]any
	changed bool
	// stuck means the choice needs a person, and why is in the report.
	stuck  bool
	report []string
	err    string
}

// suggested holds the commands a report tells a person to run next, with
// the flags that make them read what this run read.
type suggested struct {
	// resolve writes an entry to the same lockfile. The request is added.
	resolve string
	// drop runs this update again without the block at hand.
	drop string
}

// move makes the choice of one lockfile entry again. was is the manifest
// the entry was made from, or nil when it is not at hand. newPolicy says
// the lockfile was written under another policy than the one in force.
func move(w *world, old *doc.LockedBlock, oldPlain map[string]any, was *doc.Manifest, next suggested, newPolicy bool) moved {
	ref := old.Name + "@" + old.Version
	sel := old.Selection
	// A choice that needs a person is made with resolve, which adds to a
	// lockfile only under the policy it was written for. So the rest is
	// moved first, without this block, and resolve then adds it.
	halt := func(why, request string) moved {
		return moved{stuck: true, report: []string{
			old.Name + " " + old.Version + ": needs a decision. " + why,
			"  move the rest without it: " + next.drop,
			"  and then choose it: " + next.resolve + request + " (with -pick NAME@VERSION -reason WHY to take another block than the rule's)"}}
	}
	if sel == nil {
		if newPolicy {
			// Writing the new policy's digest over it would pass it off as
			// chosen under that policy.
			return halt("The lockfile does not say what it was chosen for, so it cannot be chosen again under the changed policy.",
				" -capability CAPABILITY")
		}
		return moved{entry: oldPlain, report: []string{
			old.Name + " " + old.Version + ": left as it is. The lockfile does not say what it was chosen for, so the choice cannot be made again."}}
	}
	req := sel.Request
	again := next.resolve + requestFlags(req)
	if msg := checkRequest(req); msg != "" {
		return halt("Its request is no longer one the index can answer: "+msg+".", requestFlags(req))
	}

	// First with nothing accepted, to see which block it is.
	c := choose(w, req, accepting{}, io.Discard)
	if c.err != "" {
		return moved{err: c.err}
	}
	rule := "nothing"
	if chosen := c.result.Chosen(); chosen != nil {
		rule = chosen.Ref()
	}
	// Why the block the entry holds can no longer be chosen at all, when
	// that is so: it was withdrawn, or deprecated.
	gone := ""
	for _, e := range c.result.Excluded {
		if e.Ref == ref {
			gone = " " + strings.Replace(ref, "@", " ", 1) + " cannot be chosen: " + e.Why + "."
		}
	}
	var notes []string
	switch {
	case sel.Override != nil && rule == ref:
		notes = append(notes, "  the override is gone: the rule now chooses this block by itself (it chose "+sel.Override.InsteadOf+" before)")
	case sel.Override != nil:
		// An override was a person's answer to one question: this block
		// rather than that one. It stands only while the question is the same.
		choosable := false
		for i := range c.result.Ranked {
			choosable = choosable || c.result.Ranked[i].Ref() == ref
		}
		if !choosable {
			return halt("It was taken by hand instead of "+sel.Override.InsteadOf+", and it can no longer be chosen for its request. The rule chooses "+rule+"."+gone, requestFlags(req))
		}
		if rule != sel.Override.InsteadOf {
			return halt("It was taken by hand instead of "+sel.Override.InsteadOf+", and the rule now chooses "+rule+". The reason given was: "+sel.Override.Reason, requestFlags(req))
		}
		c = choose(w, req, accepting{pick: ref, reason: sel.Override.Reason}, io.Discard)
		if c.err != "" {
			return moved{err: c.err}
		}
	case c.entry == nil:
		return halt("No block qualifies for its request any more."+gone, requestFlags(req))
	}

	now := &c.used.Block.Manifest
	var artifact doc.Artifact
	if err := recode(c.entry["artifact"], &artifact); err != nil {
		return moved{err: err.Error()}
	}
	same := c.used.Block.Digest == old.ManifestDigest && artifact == old.Artifact
	if same {
		// The very same block, so what was accepted about it still stands,
		// as far as the entry still relies on the claims it was accepted for.
		acc := carried(now, old, relied(c.entry))
		if sel.Override != nil && rule != ref {
			acc.pick, acc.reason = ref, sel.Override.Reason
		}
		c = choose(w, req, acc, io.Discard)
		if c.err != "" {
			return moved{err: c.err}
		}
	}

	// Entries made on different days for the same thing are the same entry,
	// and the old one is kept with its date. Not under a changed policy:
	// verify replays a record on its own date, and the new policy was only
	// asked about today.
	// Where the project gets a block does not change with its version, so
	// the mark that it is installed elsewhere goes with the block.
	if mark, _ := oldPlain["installed_elsewhere"].(map[string]any); mark != nil && c.entry["name"] == old.Name {
		c.entry["installed_elsewhere"] = mark
	}
	var oldSame, newSame map[string]any
	if err := recode(oldPlain, &oldSame); err != nil {
		return moved{err: err.Error()}
	}
	if err := recode(c.entry, &newSame); err != nil {
		return moved{err: err.Error()}
	}
	newSame["selection"].(map[string]any)["date"] = sel.Date
	if !newPolicy && reflect.DeepEqual(oldSame, newSame) {
		return moved{entry: oldPlain, report: []string{old.Name + " " + old.Version + ": unchanged"}}
	}

	newRef := c.used.Ref()
	head := old.Name + " " + old.Version
	switch {
	case newRef != ref:
		head += " -> " + strings.Replace(newRef, "@", " ", 1)
	case !same:
		head += ": the block changed under the same version"
	default:
		head += ": the same block, chosen again"
	}
	out := moved{entry: c.entry, changed: true, report: []string{head + "  (for " + strings.TrimSpace(requestFlags(req)) + ")"}}
	say := func(format string, v ...any) { out.report = append(out.report, "  "+fmt.Sprintf(format, v...)) }
	out.report = append(out.report, notes...)
	if gone != "" && newRef != ref {
		say("%s", strings.TrimSpace(gone))
	}
	if c.used.Block.Digest != old.ManifestDigest {
		say("manifest %s, was %s", c.used.Block.Digest, old.ManifestDigest)
	}
	if artifact != old.Artifact {
		say("files %s, were %s", artifact.Pin(), old.Artifact.Pin())
	}
	if !c.used.Meets {
		say("warning: it is the best there is, and it does not meet the policy: %s", c.used.Why)
	}
	if o := c.origin; !o.Shown {
		say("%s", originNote(o))
	}
	var known []string
	for _, k := range anys(c.entry["known_warnings"]) {
		code, _ := k.(string)
		known = append(known, code)
		if !containsString(old.KnownWarnings, code) {
			say("verify warns of %s on every run, and the entry now records it as known", code)
		}
	}
	for _, code := range old.KnownWarnings {
		if !containsString(known, code) {
			say("verify no longer warns of %s", code)
		}
	}
	claims(old, c.entry, say)
	open := duties(now, was, old, c.entry, same, say)
	if open > 0 {
		// resolve writes the whole entry anew, so the command carries what
		// the entry holds already: its override and what was kept.
		say("not accepted: %d. Read each, make the project's code handle it, and then record it with: %s", open, again+recorded(c.entry))
		say("  adding -acknowledge ID for a hazard, and -ensure CLAIM=CONDITION or -through CLAIM for a condition. Until then verify reports them.")
	}
	return out
}

// recode turns a value into another shape through JSON, which is also how
// two values that hold the same thing in different Go types come to compare.
func recode(from, to any) error {
	js, err := json.Marshal(from)
	if err != nil {
		return err
	}
	return json.Unmarshal(js, to)
}

// requestFlags writes a request as the flags that ask resolve for it.
func requestFlags(req doc.Request) string {
	var b strings.Builder
	for _, v := range req.Capabilities {
		b.WriteString(" -capability " + quote(v))
	}
	for _, v := range req.Languages {
		b.WriteString(" -language " + quote(v))
	}
	for _, v := range req.Targets {
		b.WriteString(" -target " + quote(v))
	}
	if req.Kind != "" {
		b.WriteString(" -kind " + quote(req.Kind))
	}
	return b.String()
}

// relied lists the claims an entry relies on, in its order.
func relied(entry map[string]any) []string {
	var out []string
	for _, r := range anys(entry["relied_on"]) {
		if r, ok := r.(map[string]any); ok {
			id, _ := r["claim"].(string)
			out = append(out, id)
		}
	}
	return out
}

// quote writes a value as one word of a shell command.
func quote(v string) string {
	plain := v != ""
	for _, r := range v {
		plain = plain && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_./:@=+,", r))
	}
	if plain {
		return v
	}
	return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
}

func dropFlags(names []string) string {
	var b strings.Builder
	for _, name := range names {
		b.WriteString(" -drop " + quote(name))
	}
	return b.String()
}

// recorded writes what an entry holds beside its request as the flags that
// make resolve record it again: its override, and what it accepts.
func recorded(entry map[string]any) string {
	var locked doc.LockedBlock
	if recode(entry, &locked) != nil {
		return ""
	}
	var b strings.Builder
	if sel := locked.Selection; sel != nil && sel.Override != nil {
		b.WriteString(" -pick " + quote(locked.Name+"@"+locked.Version) + " -reason " + quote(sel.Override.Reason))
	}
	for _, id := range locked.AcknowledgedLimitations {
		b.WriteString(" -acknowledge " + quote(id))
	}
	for _, r := range locked.ReliedOn {
		for _, id := range r.CallerEnsures {
			b.WriteString(" -ensure " + quote(r.Claim+"="+id))
		}
		// For the one condition it is recorded for: the claim alone would
		// also take on every other condition it can meet.
		for _, met := range r.MetBy {
			b.WriteString(" -through " + quote(r.Claim+"="+met.Condition+":"+met.Claim))
		}
	}
	return b.String()
}

// carried is what an old entry accepted that a new entry for the very same
// block can still accept, given the claims the new entry relies on. An
// acceptance for a claim that is no longer relied on has nothing to attach
// to, and resolve would refuse it.
func carried(m *doc.Manifest, old *doc.LockedBlock, on []string) accepting {
	// The claims each condition names as meeting it.
	named := map[[2]string]map[string]bool{}
	for _, c := range m.Claims {
		for _, cond := range c.Conditions {
			if cond.Enforced != "caller" {
				continue
			}
			key := [2]string{c.ID, cond.ID}
			named[key] = map[string]bool{}
			for _, id := range cond.MetBy {
				named[key][id] = true
			}
		}
	}
	// Going through a claim is kept for the very condition the old entry
	// records it for, while the claim that condition belongs to is still
	// relied on. The claim gone through is then relied on too, so what it
	// was itself met through follows.
	active := map[string]bool{}
	for _, id := range on {
		active[id] = true
	}
	var acc accepting
	kept := map[[3]string]bool{}
	for grew := true; grew; {
		grew = false
		for _, r := range old.ReliedOn {
			for _, met := range r.MetBy {
				key := [3]string{r.Claim, met.Condition, met.Claim}
				if active[r.Claim] && named[[2]string{r.Claim, met.Condition}][met.Claim] && !kept[key] {
					kept[key], active[met.Claim], grew = true, true, true
					acc.through = append(acc.through, r.Claim+"="+met.Condition+":"+met.Claim)
				}
			}
		}
	}
	sort.Strings(acc.through)
	hazards := map[string]bool{}
	for _, l := range m.Limitations {
		hazards[l.ID] = l.Kind == "hazard"
	}
	for _, id := range old.AcknowledgedLimitations {
		if hazards[id] {
			acc.acknowledge = append(acc.acknowledge, id)
		}
	}
	for _, r := range old.ReliedOn {
		for _, id := range r.CallerEnsures {
			if _, asked := named[[2]string{r.Claim, id}]; asked && active[r.Claim] {
				acc.ensure = append(acc.ensure, r.Claim+"="+id)
			}
		}
	}
	return acc
}

// claims reports how the claims relied on, and what each is worth, differ
// between the old entry and the new one.
func claims(old *doc.LockedBlock, entry map[string]any, say func(string, ...any)) {
	was := map[string]string{}
	for _, r := range old.ReliedOn {
		was[r.Claim] = r.EffectiveLevel
	}
	seen := map[string]bool{}
	for _, r := range anys(entry["relied_on"]) {
		r, _ := r.(map[string]any)
		id, _ := r["claim"].(string)
		level, _ := r["effective_level"].(string)
		seen[id] = true
		switch before, ok := was[id]; {
		case !ok:
			say("claim %s: now relied on, as %s", id, level)
		case before != level:
			say("claim %s: now %s, was %s", id, level, before)
		}
	}
	for _, r := range old.ReliedOn {
		if !seen[r.Claim] {
			say("claim %s: no longer relied on (was %s)", r.Claim, r.EffectiveLevel)
		}
	}
}

// accepted is what an entry records as taken on: hazards by id, and
// conditions by claim and id, whether the project's own code ensures one or
// it goes through another claim for it.
type accepted struct {
	hazards map[string]bool
	met     map[[2]string]bool
}

func acceptedBy(acknowledged []string, reliedOn []doc.Relied) accepted {
	a := accepted{map[string]bool{}, map[[2]string]bool{}}
	for _, id := range acknowledged {
		a.hazards[id] = true
	}
	for _, r := range reliedOn {
		for _, id := range r.CallerEnsures {
			a.met[[2]string{r.Claim, id}] = true
		}
		for _, met := range r.MetBy {
			a.met[[2]string{r.Claim, met.Condition}] = true
		}
	}
	return a
}

// duties reports every hazard and every condition left to the caller of the
// block in the new entry, beside what the old entry had accepted, and
// returns how many are not accepted now. now is the block's manifest; was
// is the manifest the old entry was made from, or nil when it is not at
// hand; same says the block is the very one the old entry held.
func duties(now, was *doc.Manifest, old *doc.LockedBlock, entry map[string]any, same bool, say func(string, ...any)) int {
	var locked doc.LockedBlock
	if err := recode(entry, &locked); err != nil {
		say("the new entry could not be read back: %v", err)
		return 0
	}
	before, after := acceptedBy(old.AcknowledgedLimitations, old.ReliedOn), acceptedBy(locked.AcknowledgedLimitations, locked.ReliedOn)
	var oldRelied []string
	reliedBefore := map[string]bool{}
	for _, r := range old.ReliedOn {
		oldRelied = append(oldRelied, r.Claim)
		reliedBefore[r.Claim] = true
	}
	// What each duty said in the old manifest, by hazard id or by claim and
	// condition id.
	words := map[[2]string]string{}
	if was != nil {
		for _, d := range gate.Duties(was, oldRelied) {
			if d.Claims == nil {
				words[[2]string{"", d.ID}] = d.Sentence()
			}
			for _, c := range d.Claims {
				words[[2]string{c, d.ID}] = d.Sentence()
			}
		}
	}
	// compare says how a duty's words stand beside the old ones.
	compare := func(key [2]string, sentence string) string {
		switch then, known := words[key]; {
		case was == nil:
			return "What it said before is not at hand, so read it as new."
		case !known:
			return "The block did not say this before."
		case then == sentence:
			return "It is worded as before."
		default:
			return "Its wording changed. Before: " + then
		}
	}
	open := 0
	seen := map[[2]string]bool{}
	kept := 0
	one := func(what string, key [2]string, sentence string, acceptedNow, acceptedBefore bool) {
		seen[key] = true
		if acceptedNow {
			// Only for the very same block: nothing else is carried.
			kept++
			return
		}
		open++
		switch {
		case acceptedBefore && same:
			say("%s: NOT accepted. It was, in a way the new record cannot keep. It says: %s", what, sentence)
		case acceptedBefore:
			say("%s: NOT accepted. It was accepted for the block as it was, and that is not carried over. %s Now: %s",
				what, compare(key, sentence), sentence)
		case same && key[0] != "" && !reliedBefore[key[0]]:
			say("%s: NOT accepted. The entry did not rely on this claim before. It says: %s", what, sentence)
		case same:
			say("%s: NOT accepted, as before: %s", what, sentence)
		default:
			say("%s: NOT accepted. %s Now: %s", what, compare(key, sentence), sentence)
		}
	}
	for _, d := range gate.Duties(now, relied(entry)) {
		if d.Claims == nil {
			key := [2]string{"", d.ID}
			one("hazard "+d.ID, key, d.Sentence(), after.hazards[d.ID], before.hazards[d.ID])
			continue
		}
		for _, c := range d.Claims {
			key := [2]string{c, d.ID}
			one("condition "+d.ID+" of claim "+c, key, d.Sentence(), after.met[key], before.met[key])
		}
	}
	// What was accepted and is no longer asked.
	var gone []string
	for id := range before.hazards {
		if !seen[[2]string{"", id}] {
			gone = append(gone, "limitation "+id+": was acknowledged, and the block lists no hazard by that id, so the record is dropped")
		}
	}
	for key := range before.met {
		if !seen[key] {
			gone = append(gone, "condition "+key[1]+" of claim "+key[0]+": was accepted, and is no longer asked of the caller for a claim the entry relies on")
		}
	}
	sort.Strings(gone)
	for _, line := range gone {
		say("%s", line)
	}
	if kept > 0 {
		say("kept: %d hazard(s) and condition(s) the project had accepted, since the block is the very same", kept)
	}
	return open
}
