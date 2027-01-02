package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"

	"github.com/bricsen/bricsen/internal/attest"
	"github.com/bricsen/bricsen/internal/doc"
)

// list is a flag that may be given more than once.
type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

// pair splits "left=right", as -confirm and -evidence take it.
func pair(flagName, v string) (string, string, error) {
	left, right, ok := strings.Cut(v, "=")
	if !ok || left == "" || right == "" {
		return "", "", fmt.Errorf("-%s %q: write it as NAME=VALUE", flagName, v)
	}
	return left, right, nil
}

func attestCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bricsen attest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	indexDir := fs.String("index", "", "a local copy of the block index (required)")
	blockName := fs.String("block", "", "the block, as NAME@VERSION (required)")
	pin := fs.String("artifact", "",
		"which of the block's artifacts, as gitCommit:HASH or sha256:HEX (needed only when it has several)")
	role := fs.String("role", "", "your part: publisher, re-runner, auditor or curator (required)")
	basis := fs.String("basis", "first-hand",
		"first-hand if you did the work, recorded if you point to someone else's public report")
	var confirm, dispute, withdraw, evidence list
	fs.Var(&confirm, "confirm", "a claim you confirm and the level you confirm it at, as CLAIM=LEVEL (repeatable)")
	fs.Var(&dispute, "dispute", "a claim you found to be wrong (repeatable)")
	fs.Var(&withdraw, "withdraw", "a claim you no longer vouch for (repeatable)")
	fs.Var(&evidence, "evidence", "where the work can be seen, as TYPE=URL; types: ci-run, report, ledger-entry, other (repeatable)")
	withdrawBlock := fs.String("withdraw-block", "",
		"say that nobody should use this block version, and why, in a sentence; it counts from a build of the block's own repository or from an attestor a project trusts")
	restoreBlock := fs.Bool("restore-block", false, "take back your own earlier -withdraw-block")
	see := fs.String("see", "", "with -withdraw-block or -restore-block: where more is written, such as an advisory, as a URL")
	issued := fs.String("issued", "", "the issue date, as YYYY-MM-DD (default: today, UTC)")
	expires := fs.String("expires", "", "the date it stops counting, as YYYY-MM-DD (default: never)")
	out := fs.String("out", "", "write to this file (default: print the unsigned statement)")
	doSign := fs.Bool("sign", false,
		"sign with Sigstore. The signature, with your identity, goes into a public log and cannot be removed")
	configPath := fs.String("signing-config", "", "a Sigstore signing configuration file (default: fetch the public one)")
	rootPath := fs.String("trusted-root", "", "a Sigstore trusted root file (default: fetch the public Sigstore root)")
	if code := parse(fs, args, stderr); code >= 0 {
		return code
	}
	fail := func(v ...any) int {
		fmt.Fprintln(stderr, append([]any{"bricsen attest:"}, v...)...)
		return 2
	}
	if *indexDir == "" || *blockName == "" || *role == "" {
		return fail("-index, -block and -role are required")
	}
	name, version, ok := strings.Cut(*blockName, "@")
	if !ok || name == "" || version == "" {
		return fail("-block must look like NAME@VERSION")
	}
	if *doSign && *out == "" {
		return fail("-sign needs -out, the file to write the signed bundle to")
	}

	r := attest.Request{Role: *role, Basis: *basis, Issued: *issued, Expires: *expires}
	if r.Issued == "" {
		r.Issued = time.Now().UTC().Format("2006-01-02")
	}
	for _, v := range confirm {
		id, level, err := pair("confirm", v)
		if err != nil {
			return fail(err)
		}
		r.Claims = append(r.Claims, attest.Claim{ID: id, Verdict: "confirmed", Level: level})
	}
	for _, id := range dispute {
		r.Claims = append(r.Claims, attest.Claim{ID: id, Verdict: "disputed"})
	}
	for _, id := range withdraw {
		r.Claims = append(r.Claims, attest.Claim{ID: id, Verdict: "withdrawn"})
	}
	// An empty reason, as from an unset variable, must not turn the
	// command into another one, so what counts is that the flag was given.
	withdrawing := false
	fs.Visit(func(f *flag.Flag) { withdrawing = withdrawing || f.Name == "withdraw-block" })
	switch {
	case withdrawing && *restoreBlock:
		return fail("-withdraw-block and -restore-block say opposite things; give one")
	case withdrawing && strings.TrimSpace(*withdrawBlock) == "":
		return fail("-withdraw-block needs the reason, in words")
	case withdrawing:
		r.Withdrawal = &attest.Block{Verdict: "withdrawn", Reason: *withdrawBlock, See: *see}
	case *restoreBlock:
		r.Withdrawal = &attest.Block{Verdict: "restored", See: *see}
	case *see != "":
		return fail("-see goes with -withdraw-block or -restore-block")
	}
	for _, v := range evidence {
		kind, url, err := pair("evidence", v)
		if err != nil {
			return fail(err)
		}
		r.Evidence = append(r.Evidence, attest.Evidence{Type: kind, URL: url})
	}

	index, err := doc.LoadIndex(*indexDir)
	if err != nil {
		return fail(err)
	}
	for i := range index {
		if index[i].Block.Name == name && index[i].Block.Version == version {
			r.Block = &index[i]
		}
	}
	if r.Block == nil {
		return fail("the index has no block", *blockName)
	}
	if r.Artifact, err = attest.PickArtifact(r.Block, *pin); err != nil {
		return fail(err)
	}
	statement, err := attest.Statement(r)
	if err != nil {
		return fail(err)
	}

	if !*doSign {
		if *out == "" {
			fmt.Fprintln(jsonPlain{stdout}, string(statement))
		} else if err := os.WriteFile(*out, append(statement, '\n'), 0o644); err != nil {
			return fail(err)
		}
		fmt.Fprintln(stderr, "note: this statement is not signed, so it proves nothing about who wrote it. Add -sign to sign it.")
		return 0
	}

	// A place for the bundle is secured first: once the signature is logged
	// it cannot be taken back, so it must not be lost to a bad path.
	keep, err := reserve(*out)
	if err != nil {
		return fail("cannot write to -out, so nothing was signed:", err)
	}
	saved := false
	defer func() {
		if !saved {
			keep.discard()
		}
	}()

	ctx := context.Background()
	token := os.Getenv("SIGSTORE_ID_TOKEN")
	if token == "" {
		reqURL, reqToken := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
		if reqURL == "" || reqToken == "" {
			return fail("no identity to sign with. Run in a GitHub Actions job that has the \"id-token: write\" permission, or set SIGSTORE_ID_TOKEN")
		}
		if token, err = attest.GitHubToken(ctx, reqURL, reqToken); err != nil {
			return fail(err)
		}
	}
	var config *root.SigningConfig
	if *configPath != "" {
		config, err = root.NewSigningConfigFromPath(*configPath)
	} else {
		config, err = root.FetchSigningConfig()
	}
	if err != nil {
		return fail("could not load the Sigstore signing configuration:", err)
	}
	var trusted *root.TrustedRoot
	if *rootPath != "" {
		trusted, err = root.NewTrustedRootFromPath(*rootPath)
	} else {
		trusted, err = root.FetchTrustedRoot()
	}
	if err != nil {
		return fail("could not load the Sigstore trusted root:", err)
	}
	raw, a, err := attest.Sign(ctx, statement, token, config, trusted)
	if raw == nil {
		return fail(err)
	}
	saved = true
	// Once it is logged it exists, so keep it even if the check after failed.
	at, werr := keep.save(append(raw, '\n'))
	if werr != nil {
		// The last place left for it.
		fmt.Fprintln(jsonPlain{stdout}, string(raw))
		return fail("the signature is logged and its bundle could not be saved, so it is printed instead:", werr)
	}
	if err != nil {
		return fail(err, "\nthe bundle is kept at", at)
	}
	if at != *out {
		// Signed and safe, but not where it was asked for, and that is not success.
		fmt.Fprintf(stderr, "bricsen attest: signed as %s (issuer %s), but the bundle could not be moved to %s. It is kept at %s\n",
			a.Signer.Identity, a.Signer.Issuer, *out, at)
		return 1
	}
	fmt.Fprintf(stdout, "signed as %s (issuer %s)\nwrote %s  %s\n", a.Signer.Identity, a.Signer.Issuer, doc.Digest(append(raw, '\n')), *out)
	return 0
}

// reserved is a file that holds the place of the output beside it.
type reserved struct {
	tmp *os.File
	out string
}

// reserve creates a temporary file in the folder of path, which shows that
// the folder exists and can be written to.
func reserve(path string) (*reserved, error) {
	if info, err := os.Stat(path); err == nil && info.IsDir() {
		return nil, fmt.Errorf("%s is a folder", path)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return nil, err
	}
	return &reserved{tmp, path}, nil
}

func (r *reserved) discard() {
	r.tmp.Close()
	os.Remove(r.tmp.Name())
}

// save writes the content and moves it into place. It returns where the
// content is: the output path, or the temporary file when the move failed.
func (r *reserved) save(content []byte) (string, error) {
	_, err := r.tmp.Write(content)
	if cerr := r.tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	if err := os.Chmod(r.tmp.Name(), 0o644); err != nil {
		return r.tmp.Name(), nil
	}
	if err := os.Rename(r.tmp.Name(), r.out); err != nil {
		return r.tmp.Name(), nil
	}
	return r.out, nil
}
