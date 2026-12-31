package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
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
	indexDir := fs.String("index", "", "a local copy of the block index (required)")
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
	if code := parse(fs, args, stderr); code >= 0 {
		return code
	}
	fail := func(v ...any) int {
		fmt.Fprintln(stderr, append([]any{"bricsen resolve:"}, v...)...)
		return 2
	}
	if *indexDir == "" || len(capabilities) == 0 {
		return fail("-index and at least one -capability are required")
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
	req := doc.Request{Capabilities: capabilities, Languages: languages, Targets: targets, Kind: *kind}
	if msg := checkRequest(req); msg != "" {
		return fail(msg)
	}

	var err error
	if in.Policy, in.PolicyDigest, err = doc.LoadPolicy(*policyPath); err != nil {
		return fail(err)
	}
	if in.Index, err = doc.LoadIndex(*indexDir); err != nil {
		return fail(err)
	}
	var files offered
	if *unsignedDir != "" {
		if in.Attestations, err = doc.LoadAttestations(*unsignedDir); err != nil {
			return fail(err)
		}
		files.addUnsigned(in.Attestations)
		fmt.Fprintln(stderr, "warning: attestations were read unsigned. Nothing proves who wrote them. Do not rely on this result.")
	}
	if *signedDir != "" {
		var trusted *root.TrustedRoot
		if *rootPath != "" {
			trusted, err = root.NewTrustedRootFromPath(*rootPath)
		} else {
			trusted, err = root.FetchTrustedRoot()
		}
		if err != nil {
			return fail("could not load the Sigstore trusted root:", err)
		}
		good, bad, err := signed.LoadDir(*signedDir, trusted)
		if err != nil {
			return fail(err)
		}
		for _, r := range bad {
			fmt.Fprintf(stderr, "ignored %s: %v\n", r.Path, r.Err)
		}
		files.addSigned(good, bad)
		in.Attestations = append(in.Attestations, good...)
	}
	snapshot := snapshotOf(in.Index, files)

	res := resolve.Select(&in, req)
	fmt.Fprintf(stderr, "index snapshot %s, chosen for %s under %s\n", snapshot, in.Today, in.Policy.Trust)
	for i := range res.Ranked {
		c := &res.Ranked[i]
		note := ""
		if !c.Meets {
			note = "; does not meet the policy: " + c.Why
		}
		fmt.Fprintf(stderr, "%d. %s (trusted %s, stated %s%s)\n", i+1, c.Ref(), c.Trusted, c.Stated, note)
	}
	for _, e := range res.Excluded {
		fmt.Fprintf(stderr, "-  %s cannot be chosen: %s\n", e.Ref, e.Why)
	}

	chosen := res.Chosen()
	rule := "nothing"
	if chosen != nil {
		rule = chosen.Ref()
	}
	var entry map[string]any
	var used *resolve.Candidate
	switch {
	case *pick != "":
		if *pick == rule {
			return fail("the rule already chooses", rule+", so there is nothing to override")
		}
		var picked *resolve.Candidate
		for i := range res.Ranked {
			if res.Ranked[i].Ref() == *pick {
				picked = &res.Ranked[i]
			}
		}
		if picked == nil {
			return fail(*pick, "is not among the blocks that can be chosen for this request")
		}
		entry, used = resolve.Entry(&in, picked, req, snapshot), picked
		entry["selection"].(map[string]any)["override"] = map[string]any{"instead_of": rule, "reason": *reason}
		fmt.Fprintf(stderr, "override: taking %s instead of %s\n", *pick, rule)
	case chosen == nil:
		fmt.Fprintln(stderr, "no block qualifies for", strings.Join(capabilities, " + ")+". Nothing was chosen.")
		return 1
	default:
		entry, used = resolve.Entry(&in, chosen, req, snapshot), chosen
		if !chosen.Meets {
			fmt.Fprintf(stderr, "warning: %s is the best there is, and it does not meet the policy: %s\n", rule, chosen.Why)
		}
	}
	if msg := takeOn(&used.Block.Manifest, entry, acknowledge, ensure, stderr); msg != "" {
		return fail(msg)
	}
	// Through JSON first, so that the entry carries the formats' own field
	// names, and through the lockfile schema, so that it is one verify accepts.
	js, err := json.Marshal([]any{entry})
	if err != nil {
		return fail(err)
	}
	var blocks any
	if err := json.Unmarshal(js, &blocks); err != nil {
		return fail(err)
	}
	lock := map[string]any{"schema": "bricsen/lock/v0", "policy_digest": in.PolicyDigest, "blocks": blocks}
	if err := doc.Validate(doc.LockSchema, lock); err != nil {
		return fail("the entry is off schema:", err)
	}
	out, err := yaml.Marshal(blocks)
	if err != nil {
		return fail(err)
	}
	fmt.Fprint(stdout, string(out))
	return 0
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
			return fmt.Sprintf("-capability %q is not a term in spec/capabilities.yaml", c)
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
func takeOn(m *doc.Manifest, entry map[string]any, acknowledge, ensure []string, stderr io.Writer) string {
	relied := entry["relied_on"].([]any)
	var claims []string
	for _, r := range relied {
		claims = append(claims, r.(map[string]any)["claim"].(string))
	}
	duties := gate.Duties(m, claims)

	// A flag is used when it accepts something. One that accepts nothing is
	// a mistake, and saying nothing would leave the duty looking accepted.
	// meanings counts the conditions that share an id: claims may give one
	// id different texts, and each is then a duty of its own.
	hazards, conditions, meanings := map[string]bool{}, map[[2]string]bool{}, map[string]int{}
	for _, d := range duties {
		for _, c := range d.Claims {
			conditions[[2]string{c, d.ID}] = true
			conditions[[2]string{"", d.ID}] = true
		}
		if d.Claims == nil {
			hazards[d.ID] = true
		} else {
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

	ensured := map[string][]string{}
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
		missing := 0
		for _, c := range d.Claims {
			if taken[[2]string{"", d.ID}] || taken[[2]string{c, d.ID}] {
				ensured[c] = append(ensured[c], d.ID)
			} else {
				missing++
			}
		}
		mark := "accepted"
		switch {
		case missing == len(d.Claims):
			mark = "NOT accepted"
		case missing > 0:
			mark = fmt.Sprintf("NOT accepted for %d of them", missing)
		}
		if missing > 0 {
			open++
		}
		fmt.Fprintf(stderr, "condition %s (%s): %s only if the caller ensures this, and nothing checks it: %s\n", d.ID, mark, d.Holds(), d.Sentence())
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
	}
	return ""
}
