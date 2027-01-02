package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
	"gopkg.in/yaml.v3"

	"github.com/bricsen/bricsen/internal/doc"
	"github.com/bricsen/bricsen/internal/gate"
	"github.com/bricsen/bricsen/internal/resolve"
	"github.com/bricsen/bricsen/internal/signed"
	"github.com/bricsen/bricsen/spec"
)

// resolveCmd returns 0 when it chose a block, 1 when nothing qualifies, and 2
// when it could not run.
func resolveCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bricsen resolve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	policyPath := fs.String("policy", "bricsen.policy.yaml", "the project's policy")
	indexDir := fs.String("index", "", indexUsage+" (default: the registry index the -lock file's blocks were chosen from)")
	signedDir := fs.String("attestations", "",
		"read signed attestations (*.sigstore.json bundles) from this folder and check their signatures")
	rootPath := fs.String("trusted-root", "", "a Sigstore trusted root file (default: fetch the public Sigstore root)")
	unsignedDir := fs.String("unsigned-attestations", "",
		"read attestations from plain YAML files in this folder, WITHOUT checking who signed them")
	var capabilities, languages, targets list
	fs.Var(&capabilities, "capability", "a capability the block must have (repeatable; one block must have them all)")
	fs.Var(&languages, "language", "a language the block must offer; with several, any one will do (repeatable)")
	fs.Var(&targets, "target", "a deployment target the block must support: container or microvm (repeatable)")
	kind := fs.String("kind", "", "the kind of block: library, container or microvm-image")
	today := fs.String("today", "", "the date to choose for, as YYYY-MM-DD (default: today, UTC)")
	pick := fs.String("pick", "", "override the rule and take this block, as NAME@VERSION; needs -reason")
	reason := fs.String("reason", "", "why -pick is right; it goes in the lockfile for review")
	var acknowledge, ensure list
	fs.Var(&acknowledge, "acknowledge", "a known hazard of the chosen block that the project accepts, by its id (repeatable)")
	fs.Var(&ensure, "ensure", "a condition the project's own code meets, as CLAIM=CONDITION (repeatable)")
	var through list
	fs.Var(&through, "through", "a claim of the chosen block whose subject the project calls, so that the conditions it sees to are met by it; "+
		"or CLAIM=CONDITION:THAT-CLAIM, for one condition of one claim only (repeatable)")
	elsewhere := fs.String("installed-elsewhere", "", "record that something outside the project's folder installs the block, and say what and where; "+
		"when the project's own files do not name the block, verify then reports it with the reason in place of failing it for not being installed: "+
		"a warning, and a failure under trusted-only. A copy that those files do name is still compared")
	here := fs.Bool("installed-here", false, "with -lock: take off a mark that the block is installed elsewhere, which is otherwise kept")
	lockPath := fs.String("lock", "", "write the entry into this lockfile, in place of an entry for the same block or request (default: print the entry)")
	if code := parse(fs, args, stderr); code >= 0 {
		return code
	}
	fail := func(v ...any) int {
		fmt.Fprintln(eachLine{stderr}, append([]any{"bricsen resolve:"}, v...)...)
		return 2
	}
	if len(capabilities) == 0 {
		return fail("at least one -capability is required")
	}
	if *indexDir == "" && *lockPath != "" {
		// A project's blocks are best chosen from one index, so the one the
		// lockfile already names is the one to go on with.
		locked, err := lockedIndexAt(*lockPath)
		if err != nil {
			return fail(err)
		}
		*indexDir = locked
	}
	if *indexDir == "" {
		return fail("-index is required: a folder, or oci://REGISTRY/NAME for an index in a registry")
	}
	if (*pick == "") != (*reason == "") {
		return fail("-pick and -reason go together: an override must say why")
	}
	in := gate.Input{Today: *today}
	if in.Today == "" {
		in.Today = time.Now().UTC().Format("2006-01-02")
	} else if _, err := time.Parse("2006-01-02", in.Today); err != nil {
		return fail("-today must look like 2027-01-31")
	}
	// An empty reason, as from a shell variable that is not set, is a
	// reason given and not one left out.
	var marked *string
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "installed-elsewhere" {
			marked = elsewhere
		}
	})
	if msg := checkElsewhere(marked, *here, "-installed-elsewhere", "-installed-here"); msg != "" {
		return fail(msg)
	}
	req := doc.Request{Capabilities: capabilities, Languages: languages, Targets: targets, Kind: *kind}
	if msg := checkRequest(req); msg != "" {
		return fail(msg)
	}

	w, err := loadWorld(sources{policy: *policyPath, index: *indexDir, signed: *signedDir, root: *rootPath, unsigned: *unsignedDir}, in.Today, eachLine{stderr})
	if err != nil {
		return fail(err)
	}
	c := choose(w, req, accepting{*pick, *reason, acknowledge, ensure, through, *elsewhere}, eachLine{stderr})
	if c.err != "" {
		return fail(c.err)
	}
	if c.entry == nil {
		return 1
	}
	in, blocks := w.in, any([]any{c.entry})
	if *lockPath != "" {
		note, err := writeLock(*lockPath, in.PolicyDigest, c.entry, *here)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintln(stderr, note)
		fmt.Fprintln(stderr, nextStep(c.entry, &c.used.Block.Manifest))
		return 0
	}
	out, err := yaml.Marshal(blocks)
	if err != nil {
		return fail(err)
	}
	// The entry is data to paste into a lockfile, so it is printed as it
	// is or not at all: one that holds a character that could drive the
	// terminal is not shown on it.
	if i := strings.IndexFunc(string(out), func(r rune) bool { return r != '\n' && drives(r) }); i >= 0 {
		return fail("the lockfile entry holds a control character, so it is not printed. Write it to a file with -lock")
	}
	fmt.Fprint(stdout, string(out))
	return 0
}

// sources says where a command reads the policy, the index and the
// attestations from.
type sources struct {
	policy, index, signed, root, unsigned string
	// unsignedNews is a folder of statements to read as news, unsigned.
	// No flag of resolve or the server sets it; the tests do.
	unsignedNews string
}

// world is everything a choice is made from: the policy, the index and the
// attestations as they were read, and the snapshot that names them.
type world struct {
	in       gate.Input
	snapshot string
	// accepted names the signed files that verified, for the lockfile.
	accepted string
	// pinned names the registry index all of it came from, or is empty.
	pinned string
	// news is what was signed since that index, where it was read from a
	// registry that has a newer one. A choice is never made from it: it
	// only stops a block withdrawn since from being taken.
	news []doc.Attestation
}

// withdrawn says whether a block version is withdrawn, by the index or by
// what was signed since. The command line and the server's tools all ask
// here, so that none of them takes or shows as fine a block another refuses.
func (w *world) withdrawn(m *doc.IndexedManifest) *gate.Withdrawal {
	return gate.Withdrawn(w.asItStands(), m)
}

// asItStands is what was read, with what was signed since counted where it
// takes something away. It is for saying what a block or a claim is worth
// today. A choice is never made from it: verify replays a choice from the
// index alone.
func (w *world) asItStands() *gate.Input {
	if len(w.news) == 0 {
		return &w.in
	}
	with := w.in
	with.Attestations = append(append([]doc.Attestation(nil), w.in.Attestations...), gate.TakesAway(w.news)...)
	return &with
}

// loadWorld reads the policy, the index and the attestations for the given
// date. What a reader should know about them, such as attestations read
// unsigned, goes to notes.
func loadWorld(from sources, today string, notes io.Writer) (*world, error) {
	w := &world{in: gate.Input{Today: today}}
	in := &w.in
	var err error
	if in.Policy, in.PolicyDigest, err = doc.LoadPolicy(from.policy); err != nil {
		return nil, err
	}
	at, err := locate(from.index, from.signed, from.unsigned, notes)
	if err != nil {
		return nil, err
	}
	from.index, from.signed, w.pinned = at.index, at.signed, at.pinned
	if in.Index, err = doc.LoadIndex(from.index); err != nil {
		return nil, err
	}
	var files offered
	if from.unsigned != "" {
		if in.Attestations, err = doc.LoadAttestations(from.unsigned); err != nil {
			return nil, err
		}
		files.addUnsigned(in.Attestations)
		fmt.Fprintln(notes, "warning: attestations were read unsigned. Nothing proves who wrote them. Do not rely on this result.")
	}
	if from.signed != "" {
		var trusted *root.TrustedRoot
		if from.root != "" {
			trusted, err = root.NewTrustedRootFromPath(from.root)
		} else {
			trusted, err = root.FetchTrustedRoot()
		}
		if err != nil {
			return nil, fmt.Errorf("could not load the Sigstore trusted root: %w", err)
		}
		got, err := signed.LoadDir(from.signed, trusted)
		if err != nil {
			return nil, err
		}
		for _, r := range got.Rejected {
			fmt.Fprintf(notes, "ignored %s: %v\n", r.Path, r.Err)
		}
		files.addSigned(got)
		in.Provenance = got.Provenance
		in.Attestations = append(in.Attestations, got.Attestations...)
	}
	w.snapshot = snapshotOf(in.Index, files)
	w.accepted = resolve.Accepted(files.accepted)
	trust := func() (*root.TrustedRoot, error) {
		if from.root != "" {
			return root.NewTrustedRootFromPath(from.root)
		}
		return root.FetchTrustedRoot()
	}
	var unchecked string
	if w.news, unchecked, err = loadNews("", from.unsignedNews, at, trust, notes); err != nil {
		return nil, err
	}
	if unchecked != "" {
		fmt.Fprintln(notes, "warning: could not look for blocks withdrawn since this index:", unchecked)
	}
	return w, nil
}

// accepting is what a caller says beside the request: an override of the
// rule, and the duties the project takes on.
type accepting struct {
	pick, reason                 string
	acknowledge, ensure, through []string
	// elsewhere, when not empty, is the project's word on what outside its
	// folder installs the block. checkElsewhere has refused a blank one.
	elsewhere string
}

// checkElsewhere says what is wrong with the two ways to set and take off
// the mark that a block is installed elsewhere, by the names the caller
// knows them under.
func checkElsewhere(elsewhere *string, here bool, set, off string) string {
	switch {
	case elsewhere == nil:
	case here:
		return set + " and " + off + " cannot go together"
	case strings.TrimSpace(*elsewhere) == "":
		return set + " must say what installs the block, and where"
	}
	return ""
}

// nextStep says what is left to do in the project once an entry is written.
func nextStep(entry map[string]any, m *doc.Manifest) string {
	if e, _ := entry["installed_elsewhere"].(map[string]any); e != nil {
		return fmt.Sprintf("The entry says the block is installed elsewhere (%q). While the project's own files do not name it, "+
			"verify reports it with that reason in place of failing it for not being installed: a warning, and a failure under trusted-only. "+
			"A copy that those files do name is still compared.", e["reason"])
	}
	return "Now add the block to the project's own dependency files as the lockfile pins it: " +
		"verify fails a block that those files do not name, and warns where it cannot tell. It comes as:\n  " +
		strings.Join(installForms(m), "\n  ")
}

// installForms says, for each form a block comes in, what to write in the
// project's own files so that verify finds the block there. The lockfile
// entry pins one form only, and verify accepts any of them.
func installForms(m *doc.Manifest) []string {
	rust := false
	for _, l := range m.Block.Languages {
		rust = rust || l == "rust"
	}
	var out []string
	for _, a := range m.Artifacts {
		// A manifest's values, each on one line: these are printed as a list.
		a.Name, a.Version, a.Repo, a.Ref, a.URL = clean(a.Name), clean(a.Version), clean(a.Repo), clean(a.Ref), clean(a.URL)
		switch a.Type {
		case "crate":
			out = append(out, fmt.Sprintf("a crate. In Cargo.toml: %s = \"=%s\". Cargo.lock must then have it with checksum %s",
				a.Name, a.Version, strings.TrimPrefix(a.Digest, "sha256:")))
		case "git":
			name := a.Name
			if name == "" {
				name = m.Block.Name
			}
			if rust {
				out = append(out, fmt.Sprintf("a git dependency. In Cargo.toml: %s = { git = %q, rev = %q }", name, a.Repo, a.Commit))
			} else {
				out = append(out, fmt.Sprintf("source code, commit %s of %s. verify cannot yet confirm a copy of it and will warn", a.Commit, a.Repo))
			}
		case "oci-image":
			ref := a.Ref
			// The digest that counts is the artifact's own, whatever the
			// reference was written with.
			if at := strings.Index(ref, "@"); at >= 0 {
				ref = ref[:at]
			}
			ref += "@" + a.Digest
			out = append(out, fmt.Sprintf("an image. In a Dockerfile or a YAML file, name it with its digest: %s", ref))
		case "archive":
			out = append(out, fmt.Sprintf("a file to download, %s with digest %s. verify cannot confirm a copy of it, so use another form where one is listed", a.URL, a.Digest))
		default:
			out = append(out, fmt.Sprintf("a %s package, which verify does not read yet and will warn about", a.Type))
		}
	}
	return out
}

// choice is the outcome of one request. entry is the lockfile entry for the
// block taken, in the formats' own field names, and nil when nothing
// qualifies. err says why the request could not be answered at all.
type choice struct {
	result resolve.Result
	used   *resolve.Candidate
	entry  map[string]any
	origin gate.Origin
	err    string
}

// choose answers a request by the fixed rule and builds the lockfile entry.
// The command line and the MCP server both call it, so a person and an
// agent get the same block for the same request. What it has to say about
// the choice, and about what the project must do itself, goes to notes.
func choose(w *world, req doc.Request, acc accepting, notes io.Writer) choice {
	in, snapshot := &w.in, w.snapshot
	res := resolve.Select(in, req)
	out := choice{result: res}
	fmt.Fprintf(notes, "index snapshot %s, chosen for %s under %s\n", snapshot, in.Today, in.Policy.Trust)
	for i := range res.Ranked {
		c := &res.Ranked[i]
		note := ""
		if !c.Meets {
			note = "; does not meet the policy: " + c.Why
		}
		fmt.Fprintf(notes, "%d. %s (trusted %s, stated %s%s)\n", i+1, c.Ref(), c.Trusted, c.Stated, note)
	}
	for _, e := range res.Excluded {
		fmt.Fprintf(notes, "-  %s cannot be chosen: %s\n", e.Ref, e.Why)
	}

	chosen := out.result.Chosen()
	rule := "nothing"
	if chosen != nil {
		rule = chosen.Ref()
	}
	var entry map[string]any
	switch {
	case acc.pick != "":
		if acc.pick == rule {
			out.err = "the rule already chooses " + rule + ", so there is nothing to override"
			return out
		}
		var picked *resolve.Candidate
		for i := range out.result.Ranked {
			if out.result.Ranked[i].Ref() == acc.pick {
				picked = &out.result.Ranked[i]
			}
		}
		if picked == nil {
			out.err = acc.pick + " is not among the blocks that can be chosen for this request"
			return out
		}
		entry, out.used = resolve.Entry(in, picked, req, snapshot), picked
		entry["selection"].(map[string]any)["override"] = map[string]any{"instead_of": rule, "reason": acc.reason}
		fmt.Fprintf(notes, "override: taking %s instead of %s\n", acc.pick, rule)
	case chosen == nil:
		fmt.Fprintln(notes, "no block qualifies for", strings.Join(req.Capabilities, " + ")+". Nothing was chosen.")
		return out
	default:
		entry, out.used = resolve.Entry(in, chosen, req, snapshot), chosen
		if !chosen.Meets {
			fmt.Fprintf(notes, "warning: %s is the best there is, and it does not meet the policy: %s\n", rule, chosen.Why)
		}
	}
	used := out.used
	if len(w.news) > 0 {
		// The index chosen from is older than the registry's newest. The
		// choice is not made anew from the news, since verify replays it
		// from this index alone, and a block withdrawn since is not taken.
		if gone := w.withdrawn(used.Block); gone != nil {
			out.err = fmt.Sprintf("%s was withdrawn after this index was published: %s has withdrawn it: %s. "+
				"Choose from the newest index with -index, or move the lockfile to it with bricsen update",
				used.Ref(), gone.ByWhom(), gone.Reason)
			return out
		}
	}
	entry["selection"].(map[string]any)["accepted"] = w.accepted
	if w.pinned != "" {
		// With this, verify can fetch the very index the choice was made from.
		entry["selection"].(map[string]any)["source"] = w.pinned
	}
	out.origin = gate.OriginOf(w.asItStands(), used.Block, used.Artifact)
	fmt.Fprintln(notes, originNote(out.origin))
	if acc.elsewhere != "" {
		entry["installed_elsewhere"] = map[string]any{"reason": strings.TrimSpace(acc.elsewhere)}
	}
	rely := func(claim string) map[string]any { return resolve.Relied(in, used, claim) }
	if msg := takeOn(&used.Block.Manifest, entry, acc.acknowledge, acc.ensure, acc.through, rely, notes); msg != "" {
		out.err = msg
		return out
	}
	// What verify will warn of on every run for as long as the project keeps
	// this block is said now and recorded, so that verify can tell it from
	// a warning that is new.
	var typed doc.LockedBlock
	if err := recode(entry, &typed); err != nil {
		out.err = err.Error()
		return out
	}
	if known := gate.StandingWarnings(w.asItStands(), typed); len(known) > 0 {
		entry["known_warnings"] = known
		fmt.Fprintf(notes, "verify will warn of this on every run, and the entry records it as known: %s\n", strings.Join(known, ", "))
	}
	// Through JSON first, so that the entry carries the formats' own field
	// names, and through the lockfile schema, so that it is one verify accepts.
	js, err := json.Marshal(entry)
	if err != nil {
		out.err = err.Error()
		return out
	}
	var plain map[string]any
	if err := json.Unmarshal(js, &plain); err != nil {
		out.err = err.Error()
		return out
	}
	lock := map[string]any{"schema": "bricsen/lock/v0", "policy_digest": in.PolicyDigest, "blocks": []any{plain}}
	if err := doc.Validate(doc.LockSchema, lock); err != nil {
		out.err = "the entry is off schema: " + err.Error()
		return out
	}
	out.entry = plain
	return out
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// checkRequest returns what is wrong with a request, or "". A term that is
// misspelled must not look like a need that no block meets.
func checkRequest(req doc.Request) string {
	raw, err := spec.FS.ReadFile("capabilities.yaml")
	if err != nil {
		return err.Error()
	}
	var terms struct {
		Capabilities map[string]string `yaml:"capabilities"`
	}
	if err := yaml.Unmarshal(raw, &terms); err != nil {
		return err.Error()
	}
	seen := map[string]bool{}
	for _, c := range req.Capabilities {
		if _, ok := terms.Capabilities[c]; !ok {
			return fmt.Sprintf("-capability %q is not a capability term. The terms are: %s. "+
				"A need that none of them names has no block yet: list what the project uses for it with \"bricsen unvetted\"",
				c, strings.Join(sortedKeys(terms.Capabilities), ", "))
		}
		if seen[c] {
			return fmt.Sprintf("-capability %q is given twice", c)
		}
		seen[c] = true
	}
	for _, t := range req.Targets {
		if t != "container" && t != "microvm" {
			return fmt.Sprintf("-target %q: use container or microvm", t)
		}
	}
	switch req.Kind {
	case "", "library", "container", "microvm-image":
	default:
		return fmt.Sprintf("-kind %q: use library, container or microvm-image", req.Kind)
	}
	return ""
}

// takeOn prints what the project has to do itself once it uses the block in
// entry, and records in the entry the duties the flags say it accepts. A
// duty that is not accepted stays out of the entry, so that verify reports
// it. It returns what is wrong with the flags, or "".
//
// A condition is accepted in one of two ways. With -ensure, the project says
// its own code meets it. With -through, the project says it goes through the
// subject of another claim, which the manifest names as seeing to the
// condition: for every condition that claim sees to, or, written
// CLAIM=CONDITION:THAT-CLAIM, for one condition of one claim. The entry then relies on that claim as well, so its level and
// attestations are recorded and checked like any other: rely builds that
// record.
func takeOn(m *doc.Manifest, entry map[string]any, acknowledge, ensure, through []string,
	rely func(claim string) map[string]any, stderr io.Writer) string {
	relied := entry["relied_on"].([]any)
	var claims []string
	on := map[string]bool{}
	for _, r := range relied {
		id := r.(map[string]any)["claim"].(string)
		claims = append(claims, id)
		on[id] = true
	}
	made := map[string]bool{}
	for _, c := range m.Claims {
		made[c.ID] = true
	}
	// -through takes a claim, for every condition that claim can meet, or
	// CLAIM=CONDITION:VIA, for that one condition of that one claim. via
	// holds the first kind, scoped the second, and gone both in the order
	// given.
	via, scoped := map[string]bool{}, map[[2]string]string{}
	var gone []string
	for _, v := range through {
		id := v
		if at, by, found := strings.Cut(v, ":"); found {
			claim, condition, ok := strings.Cut(at, "=")
			if !ok || claim == "" || condition == "" || by == "" {
				return fmt.Sprintf("-through %q: write CLAIM, or CLAIM=CONDITION:CLAIM for one condition of one claim", v)
			}
			key := [2]string{claim, condition}
			if was, said := scoped[key]; said && was != by {
				return fmt.Sprintf("-through %q: condition %s of claim %s was already given as met through %s, and one record holds one claim", v, condition, claim, was)
			}
			scoped[key], id = by, by
		} else {
			via[id] = true
		}
		if !made[id] && id == v {
			return fmt.Sprintf("-through %q: the chosen block makes no claim by that id", v)
		}
		if !made[id] {
			return fmt.Sprintf("-through %q: the chosen block makes no claim by the id %q", v, id)
		}
		known := on[id]
		for _, other := range gone {
			known = known || other == id
		}
		if !known {
			claims = append(claims, id)
		}
		gone = append(gone, id)
	}
	// The claims gone through are relied on too, so their own conditions
	// and what they in turn can be met by are among the duties.
	duties := gate.Duties(m, claims)
	for id := range via {
		useful := false
		for _, d := range duties {
			for _, other := range d.MetBy {
				useful = useful || other == id
			}
		}
		if !useful {
			return fmt.Sprintf("-through %q: the manifest does not name that claim as meeting a condition of a claim the entry relies on", id)
		}
	}
	for key, by := range scoped {
		named := false
		for _, d := range duties {
			for _, c := range d.Claims {
				for _, other := range d.MetBy {
					named = named || (c == key[0] && d.ID == key[1] && other == by)
				}
			}
		}
		if !named || by == key[0] {
			return fmt.Sprintf("-through %q: the manifest does not name claim %s as meeting condition %s of claim %s, or the entry does not rely on that claim",
				key[0]+"="+key[1]+":"+by, by, key[1], key[0])
		}
	}
	for _, id := range gone {
		if !on[id] {
			relied = append(relied, rely(id))
			on[id] = true
		}
	}
	entry["relied_on"] = relied
	level := map[string]string{}
	for _, r := range relied {
		r := r.(map[string]any)
		level[r["claim"].(string)], _ = r["effective_level"].(string)
	}

	// A flag is used when it accepts something. One that accepts nothing is
	// a mistake, and saying nothing would leave the duty looking accepted.
	// meanings counts the wordings that share an id: claims may give one id
	// different texts, and each is then a duty of its own. The same words
	// with different ways through are one meaning.
	hazards, conditions, meanings := map[string]bool{}, map[[2]string]bool{}, map[string]int{}
	wordings := map[[2]string]bool{}
	for _, d := range duties {
		for _, c := range d.Claims {
			conditions[[2]string{c, d.ID}] = true
			conditions[[2]string{"", d.ID}] = true
		}
		if d.Claims == nil {
			hazards[d.ID] = true
		} else if w := [2]string{d.ID, d.Sentence()}; !wordings[w] {
			wordings[w] = true
			meanings[d.ID]++
		}
	}
	acknowledged := map[string]bool{}
	for _, id := range acknowledge {
		if !hazards[id] {
			return fmt.Sprintf("-acknowledge %q: the chosen block lists no hazard by that id", id)
		}
		acknowledged[id] = true
	}
	taken := map[[2]string]bool{}
	for _, v := range ensure {
		claim, condition, found := strings.Cut(v, "=")
		if !found {
			claim, condition = "", v
		}
		// "=CONDITION" is a claim left out by mistake, not a way to mean all of them.
		if condition == "" || (found && claim == "") || !conditions[[2]string{claim, condition}] {
			return fmt.Sprintf("-ensure %q: write CONDITION, or CLAIM=CONDITION, for a condition left to the caller on a claim the entry relies on", v)
		}
		if !found && meanings[condition] > 1 {
			return fmt.Sprintf("-ensure %q: the claims that state this condition word it differently, so accept each as CLAIM=CONDITION, once the project's code meets that wording", v)
		}
		taken[[2]string{claim, condition}] = true
	}

	ensured, met := map[string][]string{}, map[string][]any{}
	open := 0
	for _, d := range duties {
		if d.Claims == nil {
			mark := "accepted"
			if !acknowledged[d.ID] {
				mark = "NOT accepted"
				open++
			}
			fmt.Fprintf(stderr, "hazard %s (%s): %s\n", d.ID, mark, d.Sentence())
			continue
		}
		// The first claim named for the condition that the project goes
		// through, in the manifest's sorted order, so the entry does not
		// depend on the order of the flags.
		all := ""
		for _, id := range d.MetBy {
			if via[id] && all == "" {
				all = id
			}
		}
		// Claims that share the condition may each go through another
		// claim, so what is said of a way through is said per claim gone
		// through, in the order first met.
		missing, byOther := 0, 0
		var others []string
		weaker := map[string][]string{}
		for _, c := range d.Claims {
			// What was said for this very condition comes before what was
			// said for all of them.
			by := all
			if one := scoped[[2]string{c, d.ID}]; one != "" {
				by = one
			}
			switch {
			case taken[[2]string{"", d.ID}] || taken[[2]string{c, d.ID}]:
				ensured[c] = append(ensured[c], d.ID)
			case by != "" && by != c:
				met[c] = append(met[c], map[string]any{"condition": d.ID, "claim": by})
				byOther++
				if _, seen := weaker[by]; !seen {
					others = append(others, by)
					weaker[by] = nil
				}
				if gate.Weaker(level[by], level[c]) {
					weaker[by] = append(weaker[by], fmt.Sprintf("%s is %s", c, level[c]))
				}
			default:
				missing++
			}
		}
		mark := "accepted"
		switch {
		case missing == len(d.Claims):
			mark = "NOT accepted"
		case missing > 0:
			mark = fmt.Sprintf("NOT accepted for %d of them", missing)
		case byOther == len(d.Claims):
			var subjects []string
			for _, other := range others {
				subjects = append(subjects, gate.Subjects(m, other))
			}
			mark = "met through " + strings.Join(subjects, " and ")
		}
		if missing > 0 {
			open++
		}
		fmt.Fprintf(stderr, "condition %s (%s): %s only if the caller ensures this, and nothing checks it: %s\n", d.ID, mark, d.Holds(), d.Sentence())
		for _, other := range others {
			fmt.Fprintf(stderr, "  met by going through %s, which claim %s backs as %s\n", gate.Subjects(m, other), other, level[other])
			if len(weaker[other]) > 0 {
				fmt.Fprintf(stderr, "  note: that is weaker than what it protects (%s). The condition is only as sure as claim %s.\n", strings.Join(weaker[other], "; "), other)
			}
		}
		if missing > 0 {
			for _, id := range d.MetBy {
				fmt.Fprintf(stderr, "  or go through %s and pass -through %s (claim %s, %s)\n", gate.Subjects(m, id), id, id, stated(m, id))
			}
		}
	}
	if open > 0 {
		fmt.Fprintf(stderr, "Not accepted: %d. Accept a hazard with -acknowledge ID and a condition with -ensure CONDITION, once the project's code handles it. Until then verify reports them.\n", open)
	}
	if len(acknowledge) > 0 {
		entry["acknowledged_limitations"] = []string(acknowledge)
	}
	for _, r := range relied {
		r := r.(map[string]any)
		if ids := ensured[r["claim"].(string)]; len(ids) > 0 {
			r["caller_ensures"] = ids
		}
		if m := met[r["claim"].(string)]; len(m) > 0 {
			r["met_by"] = m
		}
	}
	return ""
}

// originNote says in one line whether anything signed shows where a block's
// files came from. It is told apart from the claims: it changes no level.
// verify is what acts on it.
func originNote(o gate.Origin) string {
	switch {
	case !o.Shown:
		return "origin not shown: " + o.Why + ". This changes no level, and verify reports it: it fails under trusted-only. " +
			gate.DescribedNote(o) + described(o) + "."
	case o.Described == gate.ByCurator:
		return "origin: files signed by " + o.Builder + " (signed statement " + o.Statement + "). The description is attestor " +
			o.Curator + "'s, not the publisher's (attestation " + o.CuratorStatement + "), and verify says so."
	}
	if o.DescribedStatement != o.Statement {
		return "origin: built by " + o.Builder + " (build provenance " + o.Statement +
			"). A build of the publisher's repository signed this description in a statement of its own (signed statement " + o.DescribedStatement + ")"
	}
	return "origin: built by " + o.Builder + " (build provenance " + o.Statement + "), which signed this description too"
}

// described names the signed file that says who a description is by, for the
// end of a sentence, or nothing when no file says.
func described(o gate.Origin) string {
	if o.DescribedStatement == "" {
		return ""
	}
	if o.Described == gate.ByCurator {
		return " (attestation " + o.DescribedStatement + ")"
	}
	return " (signed statement " + o.DescribedStatement + ")"
}

// stated is the level a manifest states for one of its claims.
func stated(m *doc.Manifest, claim string) string {
	for _, c := range m.Claims {
		if c.ID == claim {
			return "stated " + c.Evidence
		}
	}
	return ""
}
