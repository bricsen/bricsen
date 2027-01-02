// Command bricsen checks a project's pinned building blocks against its policy,
// and writes the attestations that the check relies on.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"

	"github.com/bricsen/bricsen/internal/doc"
	"github.com/bricsen/bricsen/internal/gate"
	"github.com/bricsen/bricsen/internal/project"
	"github.com/bricsen/bricsen/internal/registry"
	"github.com/bricsen/bricsen/internal/resolve"
	"github.com/bricsen/bricsen/internal/signed"
)

const usage = `bricsen checks a project's pinned building blocks against its policy.

Usage:
  bricsen verify [flags]     check bricsen.lock against bricsen.policy.yaml
  bricsen search [flags] [WORD...]   list the blocks in the index, with who described each
  bricsen describe [flags] NAME      show one block: who described it, its origin, its claims and what a caller must do
  bricsen resolve [flags]    choose the block that answers a request, by a fixed rule
  bricsen update [flags]     make every choice in bricsen.lock again from a newer index, and say what changed
  bricsen unvetted [flags]   list the project's dependencies that are not blocks in bricsen.lock, as not vetted
  bricsen attest [flags]     write an attestation about a block's claims, and sign it
  bricsen mcp [flags]        serve search, describe and resolve to an agent, as an MCP server on stdin and stdout
  bricsen index push [flags] publish the index to a registry
  bricsen check FILE...      check block.yaml files one at a time, as their publisher has them before a release
  bricsen digest FILE...     print the sha256 digest the formats use for a file
  bricsen version            print the version of this tool

Run a command with -h for its flags.
`

// publicIndex is where Bricsen publishes its index, and the one registry a
// lockfile's index is fetched from unless the caller names another.
const publicIndex = "ghcr.io/bricsen/index"

// defaultRegistry is publicIndex, except in tests, which have a registry of
// their own on this machine.
var defaultRegistry = publicIndex

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run returns the exit code: 0 passed, 1 the gate failed, 2 it could not run.
func run(args []string, stdout, stderr io.Writer) int {
	out := &checked{w: stdout}
	code := dispatch(args, out, stderr)
	if out.err != nil {
		// A result that could not be written must not look like a result.
		fmt.Fprintln(stderr, "bricsen: could not write the output:", out.err)
		return 2
	}
	return code
}

// checked remembers the first error of the writer it wraps.
type checked struct {
	w   io.Writer
	err error
}

func (c *checked) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	if err != nil && c.err == nil {
		c.err = err
	}
	return n, err
}

// keepOpen is a writer the MCP transport may close without closing the
// process's own standard output.
type keepOpen struct{ io.Writer }

func (keepOpen) Close() error { return nil }

// parse reads a command's flags. It returns the exit code to stop with, or -1
// to go on: asking for help is not an error, and a stray argument is, since
// Go would silently ignore every flag after it.
func parse(fs *flag.FlagSet, args []string, stderr io.Writer) int {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "%s: unexpected argument %q; every argument is a flag\n", fs.Name(), fs.Arg(0))
		return 2
	}
	return -1
}

func dispatch(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	// What these commands print holds text from the index: a manifest's
	// words, a signer's identity, a withdrawal's reason. None of it may
	// drive the terminal it is shown on, so that a line of a result cannot
	// be redrawn by the block it is about. The MCP server speaks a protocol
	// on these streams and is left alone. Where a command writes data for a
	// program to read on standard output, it sees to it itself, so that the
	// data is not changed: JSON is escaped, and a lockfile entry with such
	// a character is not printed.
	if args[0] != "mcp" {
		stderr = plain{stderr}
	}
	switch args[0] {
	case "verify", "update", "unvetted", "check":
		stdout = plain{stdout}
	}
	switch args[0] {
	case "verify":
		return verify(args[1:], stdout, stderr)
	case "resolve":
		return resolveCmd(args[1:], stdout, stderr)
	case "update":
		return updateCmd(args[1:], stdout, stderr)
	case "unvetted":
		return unvettedCmd(args[1:], stdout, stderr)
	case "attest":
		return attestCmd(args[1:], stdout, stderr)
	case "search":
		return searchCmd(args[1:], stdout, stderr)
	case "describe":
		return describeCmd(args[1:], stdout, stderr)
	case "index":
		return indexCmd(args[1:], stdout, stderr)
	case "check":
		return checkCmd(args[1:], stdout, stderr)
	case "mcp":
		return mcpCmd(args[1:], os.Stdin, keepOpen{stdout}, stderr)
	case "digest":
		if len(args) < 2 {
			fmt.Fprintln(stderr, "bricsen digest: name at least one file")
			return 2
		}
		for _, path := range args[1:] {
			raw, err := os.ReadFile(path)
			if err != nil {
				fmt.Fprintln(stderr, "bricsen digest:", err)
				return 2
			}
			fmt.Fprintf(stdout, "%s  %s\n", doc.Digest(raw), path)
		}
		return 0
	case "version", "-version", "--version":
		return versionCmd(stdout)
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "bricsen: unknown command %q\n\n%s", args[0], usage)
	return 2
}

func verify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bricsen verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	policyPath := fs.String("policy", "bricsen.policy.yaml", "the project's policy")
	lockPath := fs.String("lock", "bricsen.lock", "the project's lockfile")
	indexDir := fs.String("index", "", indexUsage+" (default: the registry index the lockfile's blocks were chosen from)")
	signedDir := fs.String("attestations", "",
		"read signed attestations (*.sigstore.json bundles) from this folder and check their signatures")
	rootPath := fs.String("trusted-root", "",
		"a Sigstore trusted root file (default: fetch the public Sigstore root)")
	unsignedDir := fs.String("unsigned-attestations", "",
		"read attestations from plain YAML files in this folder, WITHOUT checking who signed them")
	today := fs.String("today", "", "the date to check against, as YYYY-MM-DD (default: today, UTC)")
	newsFrom := fs.String("news", "",
		"where to look for what was withdrawn or disputed since the pinned index: oci://REGISTRY/NAME, a folder of signed bundles, or off (default: the newest index of the registry the lockfile's index came from)")
	unsignedNews := fs.String("unsigned-news", "",
		"read such news from plain YAML files in this folder, WITHOUT checking who signed them")
	projectDir := fs.String("project", "",
		"the folder of the project, whose Cargo.lock, Dockerfiles and YAML files must name the lockfile's blocks (default: the folder of the lockfile)")
	elseIndex := fs.String("else-index", "",
		"a folder holding the block index, read only when -index is not given and the lockfile names no registry index")
	elseSigned := fs.String("else-attestations", "",
		"a folder of signed attestations to read with the -else-index folder")
	onlyFrom := fs.String("registry", defaultRegistry,
		"with no -index: fetch the index the lockfile names from this REGISTRY/NAME alone, by its digest, wherever the lockfile says it is kept. A lockfile whose index is not there cannot be checked")
	if code := parse(fs, args, stderr); code >= 0 {
		return code
	}
	// From here on every message is one line, whatever text it quotes.
	stdout, stderr = eachLine{stdout}, eachLine{stderr}
	in := gate.Input{Today: *today}
	if in.Today == "" {
		in.Today = time.Now().UTC().Format("2006-01-02")
	} else if _, err := time.Parse("2006-01-02", in.Today); err != nil {
		fmt.Fprintln(stderr, "bricsen verify: -today must look like 2027-01-31")
		return 2
	}
	var err error
	var fromLock string // the index as the lockfile names it, when that index is the one read
	if in.Policy, in.PolicyDigest, err = doc.LoadPolicy(*policyPath); err == nil {
		in.Lock, err = doc.LoadLock(*lockPath)
	}
	if err == nil && *indexDir == "" {
		// The lockfile says which index its blocks were chosen from. Reading
		// that one checks the choices against exactly what they were made from.
		if *indexDir, err = lockedIndex(in.Lock); err == nil && *indexDir == "" && *elseIndex != "" {
			*indexDir = *elseIndex
			if *signedDir == "" {
				*signedDir = *elseSigned
			}
		} else if err == nil && *indexDir != "" {
			// The lockfile is the project's own file, and whoever writes it
			// could name an index of their own making. The digest is taken
			// from it, and the place is not.
			named := strings.TrimPrefix(*indexDir, registry.Scheme)
			*indexDir, err = indexAt(*onlyFrom, *indexDir)
			fromLock = named
		} else if err == nil && *indexDir == "" {
			err = errors.New("-index is required, since the lockfile names no registry index: " +
				"give a folder, or oci://REGISTRY/NAME for an index in a registry")
		}
	}
	var at located
	if err == nil {
		if at, err = locate(*indexDir, *signedDir, *unsignedDir, stderr); err == nil {
			*indexDir, *signedDir = at.index, at.signed
		} else if fromLock != "" {
			err = fmt.Errorf("the lockfile names the index %s, and it could not be fetched from %s, the one registry this check reads. "+
				"A lockfile does not get to say where its index is kept: if another registry is meant, name it with -registry REGISTRY/NAME, or the index with -index: %w",
				fromLock, *onlyFrom, err)
		}
	}
	if err == nil {
		if in.Index, err = doc.LoadIndex(*indexDir); err == nil && *unsignedDir != "" {
			in.Attestations, err = doc.LoadAttestations(*unsignedDir)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "bricsen verify:", err)
		return 2
	}
	var files offered
	files.addUnsigned(in.Attestations)
	// The trusted root is loaded once, and only when something signed is read.
	var trusted *root.TrustedRoot
	trust := func() (*root.TrustedRoot, error) {
		if trusted != nil {
			return trusted, nil
		}
		var err error
		if *rootPath != "" {
			trusted, err = root.NewTrustedRootFromPath(*rootPath)
		} else {
			trusted, err = root.FetchTrustedRoot()
		}
		return trusted, err
	}
	if *signedDir != "" {
		trusted, err := trust()
		if err != nil {
			fmt.Fprintln(stderr, "bricsen verify: could not load the Sigstore trusted root:", err)
			return 2
		}
		got, err := signed.LoadDir(*signedDir, trusted)
		if err != nil {
			fmt.Fprintln(stderr, "bricsen verify:", err)
			return 2
		}
		// A bundle that fails its checks never counts. It is reported, and the
		// gate then judges the claims without it.
		for _, r := range got.Rejected {
			fmt.Fprintf(stderr, "ignored %s: %v\n", r.Path, r.Err)
		}
		files.addSigned(got)
		in.Provenance = got.Provenance
		in.Attestations = append(in.Attestations, got.Attestations...)
		fmt.Fprintf(stderr, "%d signed attestation(s) verified, %d ignored\n", len(got.Attestations), len(got.Rejected))
		if n := len(got.Provenance); n > 0 {
			fmt.Fprintf(stderr, "%d build provenance statement(s) verified. They back no claim.\n", n)
		}
	}
	switch {
	case *unsignedDir != "":
		fmt.Fprintln(stderr, "warning: attestations were read unsigned. Nothing proves who wrote them. Do not rely on this result.")
	case *signedDir == "":
		fmt.Fprintln(stderr, "note: no attestations were given, so every claim counts as asserted.")
	}

	// A pinned index never changes, so what was withdrawn after it was
	// published has to be looked for somewhere newer.
	var unchecked string
	if in.News, unchecked, err = loadNews(*newsFrom, *unsignedNews, at, trust, stderr); err != nil {
		fmt.Fprintln(stderr, "bricsen verify:", err)
		return 2
	}

	findings := gate.Evaluate(&in)
	if unchecked != "" {
		findings = append(findings, gate.Finding{Severity: gate.Warn, Code: "news-not-checked", Subject: "bricsen.lock",
			Message: "could not look for blocks withdrawn since the pinned index: " + unchecked})
	}
	// The lockfile is compared with what the project's own files install.
	if *projectDir == "" {
		*projectDir = filepath.Dir(*lockPath)
	}
	read, err := project.Scan(*projectDir)
	if err != nil {
		fmt.Fprintln(stderr, "bricsen verify:", err)
		return 2
	}
	used, notes := gate.Used(&in, read)
	findings = append(findings, used...)
	for _, n := range notes {
		fmt.Fprintln(stderr, "note:", n)
	}
	snapshot := snapshotOf(in.Index, files)
	// When all of it came from one registry index, a record that names that
	// index must carry its snapshot.
	chosen, _ := resolve.ReplayFrom(&in, snapshot, resolve.Accepted(files.accepted), at.pinned)
	findings = append(findings, chosen...)
	sort.SliceStable(findings, func(i, j int) bool {
		return findings[i].Severity == gate.Fail && findings[j].Severity != gate.Fail
	})
	elsewhere := 0
	for _, b := range in.Lock.Blocks {
		if b.Selection != nil && b.Selection.Index != snapshot {
			elsewhere++
		}
	}
	if elsewhere > 0 {
		fmt.Fprintf(stderr, "note: %d choice(s) were made from another index snapshot than %s, so they were not replayed.\n",
			elsewhere, snapshot)
	}
	// The warnings the lockfile already records come first and are marked,
	// so that what is new is what a reader sees last, above the count.
	fails, known := 0, 0
	for _, f := range findings {
		if gate.Known(in.Lock, f) {
			known++
			fmt.Fprintf(stdout, "KNOWN [%s] %s: %s\n", f.Code, f.Subject, f.Message)
		}
	}
	for _, f := range findings {
		switch {
		case gate.Known(in.Lock, f):
			continue
		case f.Severity == gate.Fail:
			fails++
		}
		fmt.Fprintln(stdout, f)
	}
	fmt.Fprintf(stdout, "%d block(s) checked under %s: %d failure(s), %d new warning(s), %d known warning(s)\n",
		len(in.Lock.Blocks), in.Policy.Trust, fails, len(findings)-fails-known, known)
	if fails > 0 {
		return 1
	}
	return 0
}

// offered is every attestation file given, by the digest of the bytes that
// were read when it was loaded, whether or not it could be used. The
// snapshot is made from these and never from a second read of the folders,
// so it names exactly what the choice was made from.
type offered struct {
	signed, unsigned []string
	// accepted are the signed files that verified, a part of signed.
	accepted []string
}

func (o *offered) addUnsigned(as []doc.Attestation) {
	for i := range as {
		o.unsigned = append(o.unsigned, as[i].Source)
	}
}

// addSigned counts every bundle offered: attestations, build provenance and
// the rejected. One with nothing behind it, such as a link to nothing, has
// no bytes to count and is left out.
func (o *offered) addSigned(got signed.Loaded) {
	for i := range got.Attestations {
		o.signed = append(o.signed, got.Attestations[i].Source)
		o.accepted = append(o.accepted, got.Attestations[i].Source)
	}
	for i := range got.Provenance {
		o.signed = append(o.signed, got.Provenance[i].Source)
		o.accepted = append(o.accepted, got.Provenance[i].Source)
	}
	for _, r := range got.Rejected {
		if r.Digest != "" {
			o.signed = append(o.signed, r.Digest)
		}
	}
}

// snapshotOf identifies the index as it was given: every manifest, and every
// attestation file offered.
func snapshotOf(index []doc.IndexedManifest, files offered) string {
	var manifests []string
	for _, m := range index {
		manifests = append(manifests, m.Digest)
	}
	return resolve.Snapshot(manifests, files.signed, files.unsigned)
}
