package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/bricsen/bricsen/internal/doc"
	"github.com/bricsen/bricsen/internal/gate"
	"github.com/bricsen/bricsen/internal/project"
)

// unvettedCmd fills in the lockfile's list of dependencies that are not
// blocks from the project's own files, so that nobody has to type out what
// Cargo.lock and the Dockerfiles already say.
//
// Listing a dependency vets nothing and hides nothing. verify reports every
// entry of the list on every run: it warns under trusted-preferred and
// fails under trusted-only, unless the policy has an exception for it. So
// the command only ever runs when a person asks, it prints each entry it
// adds, and each entry carries the reason that person gave.
func unvettedCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bricsen unvetted", flag.ContinueOnError)
	fs.SetOutput(stderr)
	lockPath := fs.String("lock", "bricsen.lock", "the project's lockfile, which must be there already")
	indexDir := fs.String("index", "", indexUsage+" (default: the registry index the lockfile's blocks were chosen from)")
	projectDir := fs.String("project", "", "the folder of the project, whose Cargo.lock, Dockerfiles and YAML files name its dependencies (default: the folder of the lockfile)")
	reason := fs.String("reason", "", "why these dependencies are used without being blocks; it is written on every entry added, for review")
	prune := fs.Bool("prune", false, "also take out the entries that the project's files no longer name")
	dryRun := fs.Bool("dry-run", false, "say what would change and write nothing")
	if code := parse(fs, args, stderr); code >= 0 {
		return code
	}
	// From here on every message is one line, whatever text it quotes.
	stdout, stderr = eachLine{stdout}, eachLine{stderr}
	fail := func(v ...any) int {
		fmt.Fprintln(stderr, append([]any{"bricsen unvetted:"}, v...)...)
		return 2
	}

	// The lockfile is read twice over, as update reads it: as the gate
	// sees it, and as plain values, so that what stays is written back whole.
	raw, err := os.ReadFile(*lockPath)
	if err != nil {
		return fail(fmt.Sprintf("%v. The list is kept in the lockfile, which \"bricsen resolve -lock\" makes", err))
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

	// The index names every form a block comes in. Without blocks there is
	// nothing to look up in it.
	in := gate.Input{Lock: lock, Policy: &doc.Policy{Trust: "open"}}
	if len(lock.Blocks) > 0 {
		if *indexDir == "" {
			if *indexDir, err = lockedIndex(lock); err != nil {
				return fail(err)
			}
			if *indexDir == "" {
				return fail("-index is required, since the lockfile names no registry index: " +
					"give a folder, or oci://REGISTRY/NAME for an index in a registry")
			}
		}
		at, err := locate(*indexDir, "", "", stderr)
		if err != nil {
			return fail(err)
		}
		if in.Index, err = doc.LoadIndex(at.index); err != nil {
			return fail(err)
		}
	}
	if *projectDir == "" {
		*projectDir = filepath.Dir(*lockPath)
	}
	read, err := project.Scan(*projectDir)
	if err != nil {
		return fail(err)
	}

	type entry struct{ name, version string }
	named := map[entry]bool{}
	var add []gate.Dependency
	for _, d := range gate.NotBlocks(&in, read) {
		e := entry{d.Name, d.Version}
		if !d.Listed && !named[e] {
			add = append(add, d)
		}
		named[e] = true
	}
	// An entry stays while any file names it, in any spelling: what is
	// added is told apart from what is still there.
	// A package that is now only a dependency of a dependency is still named.
	for _, pkg := range read.Packages {
		named[entry{pkg.Name, pkg.Version}] = true
	}
	for _, img := range read.Images {
		for _, n := range []string{img.Name, img.Repo} {
			for _, v := range []string{img.Version(), img.Tag, img.Digest} {
				if v != "" {
					named[entry{n, v}] = true
				}
			}
		}
	}
	// What was not read may still name an entry, so nothing is taken out.
	unread := len(read.NotRead) + len(read.Unreadable)
	if *prune && unread > 0 {
		return fail(fmt.Sprintf("-prune needs every file of the project read, and %d file(s) or image reference(s) were not: "+
			"an entry they name would be taken out. \"bricsen verify\" names them", unread))
	}
	sort.SliceStable(add, func(i, j int) bool {
		if add[i].Name != add[j].Name {
			return add[i].Name < add[j].Name
		}
		return add[i].Version < add[j].Version
	})
	if len(add) > 0 && strings.TrimSpace(*reason) == "" && !*dryRun {
		return fail(fmt.Sprintf("%d dependency(ies) would be added, and each entry needs a reason: give -reason, or look first with -dry-run", len(add)))
	}

	list := []any{}
	gone := 0
	for _, u := range anys(plain["unvetted"]) {
		u, _ := u.(map[string]any)
		name, _ := u["dependency"].(string)
		version, _ := u["version"].(string)
		if *prune && !named[entry{name, version}] {
			fmt.Fprintf(stdout, "- %s %s  (the project's files no longer name it)\n", name, version)
			gone++
			continue
		}
		list = append(list, u)
	}
	for _, d := range add {
		fmt.Fprintf(stdout, "+ %s %s  (%s in %s)\n", d.Name, d.Version, d.What, d.Where)
		list = append(list, map[string]any{"dependency": d.Name, "version": d.Version, "reason": strings.TrimSpace(*reason)})
	}

	// What was not read cannot be listed, and silence would pass for none.
	if n := unread; n > 0 {
		fmt.Fprintf(stderr, "note: %d file(s) or image reference(s) of the project were not read, so their dependencies are not listed. \"bricsen verify\" names them.\n", n)
	}
	switch {
	case len(add) == 0 && gone == 0:
		fmt.Fprintf(stderr, "nothing to change in %s\n", *lockPath)
		return 0
	case *dryRun:
		fmt.Fprintf(stderr, "%d dependency(ies) would be added to %s and %d taken out. Nothing was written.\n", len(add), *lockPath, gone)
		return 0
	}
	var unvetted any
	if len(list) > 0 {
		unvetted = list
	}
	digest, _ := plain["policy_digest"].(string)
	// An empty list, not none: a lockfile may hold no blocks.
	blocks := append([]any{}, anys(plain["blocks"])...)
	if err := saveLock(*lockPath, digest, blocks, unvetted); err != nil {
		return fail(err)
	}
	fmt.Fprintf(stderr, "updated %s: %d dependency(ies) added as not vetted, %d taken out, %d listed in all\n", *lockPath, len(add), gone, len(list))
	if len(add) > 0 {
		fmt.Fprintln(stderr, "Listing a dependency does not vet it. verify reports each one on every run: "+
			"it warns under trusted-preferred, and fails under trusted-only unless the policy has an exception for it. "+
			"Review what was added before you commit the lockfile.")
	}
	return 0
}
