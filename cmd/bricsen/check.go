package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/bricsen/bricsen/internal/doc"
	"github.com/bricsen/bricsen/spec"
)

// Placeholders a publisher keeps in the block.yaml in its repository, for a
// release to fill in: a manifest names the commit it is released from and
// the digest of an archive that does not exist before the release.
const (
	noCommit = "0000000000000000000000000000000000000000"
	noDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
)

// checkCmd checks block.yaml files one at a time, as a publisher has them
// before they are in any index. It applies every rule the index applies to a
// manifest, and a few a release needs.
func checkCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bricsen check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: bricsen check [flags] BLOCK.YAML...")
		fs.PrintDefaults()
	}
	release := fs.Bool("release", false,
		"check the file as it is released: no placeholder commit or digest may be left")
	commit := fs.String("commit", "", "with -release: the commit being released, which the manifest must name")
	version := fs.String("version", "", "with -release: the version being released, which the manifest must name")
	var files list
	fs.Var(&files, "file", "a released file, such as the archive, as FILE or FILE=URL; an artifact must be pinned by its digest and, with a URL, be an archive served from exactly there (repeatable)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	// From here on every message is one line, whatever text it quotes.
	stdout, stderr = eachLine{stdout}, eachLine{stderr}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "bricsen check: name at least one block.yaml")
		return 2
	}
	if !*release && (*commit != "" || *version != "") {
		fmt.Fprintln(stderr, "bricsen check: -commit and -version go with -release")
		return 2
	}
	terms, err := loadTerms()
	if err != nil {
		fmt.Fprintln(stderr, "bricsen check:", err)
		return 2
	}
	var pinned []releasedFile
	for _, f := range files {
		r := releasedFile{path: f}
		// A URL may follow the path. A path may hold a "=" of its own.
		// The first one counts: a URL may hold another in its query.
		at := -1
		for _, scheme := range []string{"=https://", "=http://"} {
			if i := strings.Index(f, scheme); i >= 0 && (at < 0 || i < at) {
				at = i
			}
		}
		if at >= 0 {
			r.path, r.url = f[:at], f[at+1:]
		}
		if r.digest, err = fileDigest(r.path); err != nil {
			fmt.Fprintln(stderr, "bricsen check:", err)
			return 2
		}
		pinned = append(pinned, r)
	}
	failed := false
	for _, path := range fs.Args() {
		problems, notes, digest, err := checkManifest(path, terms, *release, *commit, *version, pinned)
		if err != nil {
			fmt.Fprintln(stderr, "bricsen check:", err)
			return 2
		}
		for _, p := range problems {
			fmt.Fprintf(stdout, "%s: %s\n", path, p)
		}
		for _, n := range notes {
			fmt.Fprintf(stdout, "%s: note: %s\n", path, n)
		}
		if len(problems) > 0 {
			failed = true
			continue
		}
		fmt.Fprintf(stdout, "%s: ok  %s\n", path, digest)
	}
	if failed {
		return 1
	}
	return 0
}

// releasedFile is a file given with -file: its digest, and the address it
// will be served from when one was given.
type releasedFile struct {
	path, url, digest string
}

type termLists struct {
	capabilities, uses, trusted map[string]string
}

func loadTerms() (termLists, error) {
	var out termLists
	read := func(file, key string, into *map[string]string) error {
		raw, err := spec.FS.ReadFile(file)
		if err != nil {
			return err
		}
		var v map[string]map[string]string
		if err := yaml.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		*into = v[key]
		return nil
	}
	if err := read("capabilities.yaml", "capabilities", &out.capabilities); err != nil {
		return out, err
	}
	if err := read("uses.yaml", "uses", &out.uses); err != nil {
		return out, err
	}
	if err := read("trusted-terms.yaml", "trusted", &out.trusted); err != nil {
		return out, err
	}
	return out, nil
}

func fileDigest(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// checkedManifest is what the extra rules read of a manifest that already passed
// the schema.
type checkedManifest struct {
	Block struct {
		Name         string   `json:"name"`
		Version      string   `json:"version"`
		Capabilities []string `json:"capabilities"`
		UsedFor      []string `json:"used_for"`
	} `json:"block"`
	Source struct {
		Repo   string `json:"repo"`
		Commit string `json:"commit"`
	} `json:"source"`
	Artifacts []struct {
		Type   string `json:"type"`
		Repo   string `json:"repo"`
		Commit string `json:"commit"`
		Digest string `json:"digest"`
		URL    string `json:"url"`
	} `json:"artifacts"`
	Claims []struct {
		ID       string   `json:"id"`
		Evidence string   `json:"evidence"`
		Trusted  []string `json:"trusted"`
		Proof    *struct {
			SameAs    string   `json:"same_as"`
			Reproduce []string `json:"reproduce"`
		} `json:"proof"`
		Conditions []struct {
			ID string `json:"id"`
		} `json:"conditions"`
		Review *struct {
			Audits []json.RawMessage `json:"audits"`
		} `json:"review"`
	} `json:"claims"`
	Limitations []struct {
		ID string `json:"id"`
	} `json:"limitations"`
}

// checkManifest returns what is wrong with one manifest, and what its
// publisher should know that is not wrong. The error is for a file that
// cannot be read at all.
func checkManifest(path string, terms termLists, release bool, commit, version string, files []releasedFile) (problems, notes []string, digest string, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, "", err
	}
	if _, digest, err = doc.LoadManifest(path); err != nil {
		// The message names the path already.
		return []string{strings.TrimPrefix(err.Error(), path+": ")}, nil, "", nil
	}
	v, err := doc.Parse(raw)
	if err != nil {
		return nil, nil, "", err
	}
	js, err := json.Marshal(v)
	if err != nil {
		return nil, nil, "", err
	}
	var m checkedManifest
	if err := json.Unmarshal(js, &m); err != nil {
		return nil, nil, "", err
	}
	bad := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }
	note := func(format string, a ...any) { notes = append(notes, fmt.Sprintf(format, a...)) }

	for _, c := range m.Block.Capabilities {
		if _, ok := terms.capabilities[c]; !ok {
			bad("capability %q is not in spec/capabilities.yaml; a new term is a pull request to Bricsen", c)
		}
	}
	for _, u := range m.Block.UsedFor {
		if _, ok := terms.uses[u]; !ok {
			bad("used_for %q is not in spec/uses.yaml", u)
		}
	}
	twice := func(what string, ids []string) {
		seen := map[string]int{}
		for _, id := range ids {
			seen[id]++
			if seen[id] == 2 {
				bad("%s id %q is used twice", what, id)
			}
		}
	}
	full := map[string]bool{}
	var claimIDs, limitationIDs []string
	for _, c := range m.Claims {
		claimIDs = append(claimIDs, c.ID)
		full[c.ID] = c.Proof != nil && c.Proof.SameAs == ""
	}
	for _, l := range m.Limitations {
		limitationIDs = append(limitationIDs, l.ID)
	}
	twice("claim", claimIDs)
	twice("limitation", limitationIDs)
	asserted := 0
	for _, c := range m.Claims {
		for _, t := range c.Trusted {
			if _, ok := terms.trusted[t]; !ok {
				bad("claim %q: %q is not in spec/trusted-terms.yaml", c.ID, t)
			}
		}
		if c.Proof != nil && c.Proof.SameAs != "" && !full[c.Proof.SameAs] {
			bad("claim %q: proof.same_as must name a claim with a full proof", c.ID)
		}
		var conds []string
		for _, cond := range c.Conditions {
			conds = append(conds, cond.ID)
		}
		twice(fmt.Sprintf("claim %q: condition", c.ID), conds)
		switch c.Evidence {
		case "asserted":
			asserted++
		case "audited":
			if c.Review == nil || len(c.Review.Audits) == 0 {
				note("claim %q is stated as audited and lists no audit under review.audits, so nobody can see which version was audited", c.ID)
			}
		}
	}
	if asserted == len(m.Claims) {
		note("every claim is asserted: the publisher's word alone. Under a policy that requires more, the block is not chosen")
	}

	placeholders := 0
	if m.Source.Commit == noCommit {
		placeholders++
	}
	// An artifact is pinned by its commit when it is a git commit and by its
	// digest otherwise, whatever else it names.
	pins := map[string][]string{}
	for _, a := range m.Artifacts {
		if a.Type == "git" {
			if a.Commit == noCommit {
				placeholders++
			}
			continue
		}
		if a.Digest == noDigest {
			placeholders++
		}
		pins[a.Digest] = append(pins[a.Digest], a.Type+" "+a.URL)
	}
	switch {
	case release && placeholders > 0:
		bad("a placeholder commit or digest is left; a released manifest names the real ones")
	case placeholders > 0:
		note("the commit or a digest is still a placeholder, for the release to fill in")
	}
	if release {
		if commit != "" && m.Source.Commit != commit {
			bad("source.commit is %s, and the release is of %s", m.Source.Commit, commit)
		}
		for _, a := range m.Artifacts {
			if commit != "" && a.Type == "git" && sameRepo(a.Repo, m.Source.Repo) && a.Commit != commit {
				bad("the git artifact names commit %s, and the release is of %s", a.Commit, commit)
			}
		}
		if version != "" && m.Block.Version != version {
			bad("block.version is %q, and the release is of %q", m.Block.Version, version)
		}
	}
	for _, f := range files {
		as, ok := pins[f.digest]
		switch {
		case !ok:
			bad("no artifact is pinned by the digest of %s, which is %s", f.path, f.digest)
		case f.url != "" && !containsString(as, "archive "+f.url):
			bad("no archive artifact with the digest of %s is served from exactly %s", f.path, f.url)
		}
	}
	return problems, notes, digest, nil
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// sameRepo compares two repository addresses as a host treats them: without
// regard to case, a trailing slash or ".git".
func sameRepo(a, b string) bool {
	trim := func(s string) string {
		return strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(s, "/"), ".git"))
	}
	return a != "" && trim(a) == trim(b)
}
