package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/sigstore/sigstore-go/pkg/root"

	"github.com/bricsen/bricsen/internal/doc"
	"github.com/bricsen/bricsen/internal/gate"
	"github.com/bricsen/bricsen/internal/resolve"
	"github.com/bricsen/bricsen/internal/signed"
)

// registryRepo is this registry's own repository. A curator whose signing
// workflow is in it is named as Bricsen on the page.
const registryRepo = "https://github.com/bricsen/bricsen/"

// pageCmd writes the page that lists every block in the index with who
// described it. The page is made from the signed files alone: a manifest's
// own words about who wrote it are not read, since anyone can write them.
//
// No project's policy is asked. Every signer of a verified curator
// statement is named, whoever they are, and it is for a reader to decide
// whom to trust. A statement counts on the day of the newest statement in
// the folder, so the same folders always give the same page.
func pageCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bricsen index page", flag.ContinueOnError)
	fs.SetOutput(stderr)
	indexDir := fs.String("index", "", "the folder of manifests (required)")
	signedDir := fs.String("attestations", "", "the folder of signed files (*.sigstore.json bundles) (required)")
	rootPath := fs.String("trusted-root", "", "a Sigstore trusted root file, to check signatures offline")
	if code := parse(fs, args, stderr); code >= 0 {
		return code
	}
	if *indexDir == "" || *signedDir == "" {
		fmt.Fprintln(stderr, "bricsen index page: -index and -attestations are required")
		return 2
	}
	page, err := blocksPage(*indexDir, *signedDir, *rootPath, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "bricsen index page:", err)
		return 2
	}
	fmt.Fprint(stdout, page)
	return 0
}

// blocksPage is the page as Markdown, written to sit in docs/ beside the
// index/ and signed/ folders it links to.
func blocksPage(indexDir, signedDir, rootPath string, notes io.Writer) (string, error) {
	index, err := doc.LoadIndex(indexDir)
	if err != nil {
		return "", err
	}
	var trusted *root.TrustedRoot
	if rootPath != "" {
		trusted, err = root.NewTrustedRootFromPath(rootPath)
	} else {
		trusted, err = root.FetchTrustedRoot()
	}
	if err != nil {
		return "", fmt.Errorf("could not load the Sigstore trusted root: %w", err)
	}
	got, err := signed.LoadDir(signedDir, trusted)
	if err != nil {
		return "", err
	}
	// A bundle that does not verify names nobody, and a page made without
	// it would say less than the folder holds. So it is an error here.
	for _, r := range got.Rejected {
		fmt.Fprintf(notes, "refused %s: %v\n", r.Path, r.Err)
	}
	if len(got.Rejected) > 0 {
		return "", fmt.Errorf("%d signed file(s) could not be used, so the page was not written", len(got.Rejected))
	}

	// The file each statement was read from, by its digest.
	file := map[string]string{}
	entries, err := os.ReadDir(signedDir)
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sigstore.json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(signedDir, e.Name()))
		if err != nil {
			return "", err
		}
		file[doc.Digest(raw)] = e.Name()
	}

	// Every curator who signed is asked about, under their own identity.
	in := gate.Input{Policy: &doc.Policy{}, Provenance: got.Provenance, Attestations: got.Attestations}
	signer := map[string]*doc.Attestation{}
	known := map[string]bool{}
	for i := range got.Attestations {
		a := &got.Attestations[i]
		signer[a.Source] = a
		if a.Predicate.Issued > in.Today {
			in.Today = a.Predicate.Issued
		}
		key := a.Signer.Identity + "\n" + a.Signer.Issuer
		if a.Predicate.Role != "curator" || known[key] {
			continue
		}
		known[key] = true
		in.Policy.Attestors = append(in.Policy.Attestors, doc.Attestor{ID: a.Signer.Identity, Identity: a.Signer.Identity,
			Issuer: a.Signer.Issuer, Levels: []string{"proven", "audited", "fuzzed", "tested"}})
	}
	builder := map[string]string{}
	for i := range got.Provenance {
		builder[got.Provenance[i].Source] = got.Provenance[i].Builder.Identity
	}

	sort.SliceStable(index, func(i, j int) bool {
		a, b := index[i].Block, index[j].Block
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return resolve.NewerVersion(a.Version, b.Version)
	})
	var rows strings.Builder
	count := map[string]int{}
	for i := range index {
		m := &index[i]
		// Whose the manifest is does not depend on the artifact asked about.
		o := gate.Origin{Described: gate.ByUnknown}
		if len(m.Artifacts) > 0 {
			o = gate.OriginOf(&in, m, m.Artifacts[0])
		}
		who, by, until := "Not known", "nothing signed says", ""
		switch o.Described {
		case gate.ByPublisher:
			who, by = "Its publisher", "`"+cell(builder[o.DescribedStatement])+"`"
		case gate.ByCurator:
			who = "A curator"
			a := signer[o.DescribedStatement]
			if strings.HasPrefix(a.Signer.Identity, registryRepo) && (a.Signer.Repo == "" || a.Signer.Repo+"/" == registryRepo) {
				who = "Bricsen"
			}
			by, until = "`"+cell(a.Signer.Identity)+"`", a.Predicate.Expires
		}
		count[who]++
		link := ""
		if name := file[o.DescribedStatement]; name != "" {
			link = "[" + cell(name) + "](../signed/" + name + ")"
		}
		fmt.Fprintf(&rows, "| [%s](../index/%s/%s/block.yaml) | %s | %s | %s | %s | %s |\n",
			cell(m.Block.Name), m.Block.Name, m.Block.Version, cell(m.Block.Version), who, by, link, until)
	}

	var page strings.Builder
	page.WriteString(`<!-- Generated by "bricsen index page". Do not edit by hand: a test fails when this file and the signed files disagree. -->

# Who described each block

Every block in the index has a ` + "`block.yaml`" + ` that describes it. This page says who wrote each
one, as the signed files in [` + "`signed/`" + `](../signed) show. Nothing here is taken from a
manifest's own words.

- **Its publisher**: a build of the block's own source repository signed the manifest. The
  claims in it are the publisher's own.
- **Bricsen**: Bricsen wrote the manifest from the project's public documents and signed, in the
  role of curator, that it is Bricsen's description. The project has not reviewed or signed it,
  so every claim in it is Bricsen's account.
- **A curator**: the same, by someone other than Bricsen.
- **Not known**: nothing signed says who wrote the manifest.

This is apart from whether a block's files are shown to come from its publisher, which the tools
report as the block's origin. See [When the publisher has not written the
manifest](../README.md#when-the-publisher-has-not-written-the-manifest).

`)
	fmt.Fprintf(&page, "%d block version(s): %d described by the publisher, %d by Bricsen, %d by another curator, %d not known.",
		len(index), count["Its publisher"], count["Bricsen"], count["A curator"], count["Not known"])
	if in.Today != "" {
		fmt.Fprintf(&page, " Statements are counted as they stood on %s, the date of the newest one.", in.Today)
	}
	page.WriteString(`

| Block | Version | Described by | Signed by | Signed file | Holds until |
|---|---|---|---|---|---|
`)
	page.WriteString(rows.String())
	page.WriteString(`
The tools say the same about one block: ` + "`bricsen resolve`" + ` in its notes, ` + "`bricsen verify`" + ` in its
findings, and the MCP server's ` + "`describe`" + ` and ` + "`resolve`" + ` as ` + "`origin.described_by`" + `. They name a
curator only when the project's policy trusts that curator, so a project that does not trust
Bricsen's describing workflow is told ` + "`unknown`" + ` for the blocks Bricsen described.

To make this page again after ` + "`index/`" + ` or ` + "`signed/`" + ` changes:

` + "```bash\ngo run ./cmd/bricsen index page -index index -attestations signed > docs/blocks.md\n```\n")
	return page.String(), nil
}

// cell makes text safe for one cell of a Markdown table.
func cell(s string) string {
	return strings.NewReplacer("|", "\\|", "\n", " ", "`", "'").Replace(s)
}
