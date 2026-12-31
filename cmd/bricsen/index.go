package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"

	"github.com/bricsen/bricsen/internal/doc"
	"github.com/bricsen/bricsen/internal/registry"
	"github.com/bricsen/bricsen/internal/signed"
)

// indexUsage describes the -index flag wherever it is offered.
const indexUsage = "the block index: a folder, or oci://REGISTRY/NAME[:TAG|@DIGEST] to fetch it from a registry"

// fetchTimeout bounds one exchange with a registry.
const fetchTimeout = 2 * time.Minute

// registryOptions is changed only by tests.
var registryOptions registry.Options

// located is where a command reads the index from, once any fetch is done.
type located struct {
	// index and signed are folders on disk. signed is empty when no signed
	// files are to be read.
	index, signed string
	// pinned names the registry index by its digest when everything the
	// command reads came from it, so that the lockfile can say where to get
	// exactly this index again. Otherwise it is empty.
	pinned string
}

// locate turns the -index value into folders. A value that starts with
// oci:// is fetched from a registry; the signed files that come with it are
// read unless -attestations names others.
func locate(index, signedFlag, unsignedFlag string, notes io.Writer) (located, error) {
	if !strings.HasPrefix(index, registry.Scheme) {
		return located{index: index, signed: signedFlag}, nil
	}
	cache, err := cacheDir()
	if err != nil {
		return located{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
	defer cancel()
	got, err := registry.Fetch(ctx, index, cache, registryOptions)
	if err != nil {
		return located{}, err
	}
	fmt.Fprintf(notes, "index read from %s\n", got.Pinned)
	out := located{index: got.Index, signed: signedFlag}
	if signedFlag == "" {
		out.signed = got.Signed
		if unsignedFlag == "" {
			out.pinned = got.Pinned
		}
	}
	return out, nil
}

// cacheDir is where fetched indexes are kept. BRICSEN_CACHE names another
// place than the user's own cache folder.
func cacheDir() (string, error) {
	if dir := os.Getenv("BRICSEN_CACHE"); dir != "" {
		return filepath.Join(dir, "index"), nil
	}
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("no folder to keep a fetched index in (set BRICSEN_CACHE): %w", err)
	}
	return filepath.Join(dir, "bricsen", "index"), nil
}

// lockedIndex is the registry index a lockfile's choices were made from, as
// an -index value, or empty when the lockfile names none. Choices made from
// different indexes give no single answer, and that is an error: the caller
// must then say which index to read.
func lockedIndex(lock *doc.Lock) (string, error) {
	// An index is its digest, wherever it is kept and however the
	// reference is spelled. Of several places for one index, the first in
	// order is read, so the answer does not depend on the lockfile's order.
	seen := map[string]string{}
	for _, b := range lock.Blocks {
		if b.Selection == nil || b.Selection.Source == "" {
			continue
		}
		digest, source, err := registry.Pinned(b.Selection.Source)
		if err != nil {
			return "", fmt.Errorf("%s %s: %w", b.Name, b.Version, err)
		}
		if was, ok := seen[digest]; !ok || source < was {
			seen[digest] = source
		}
	}
	var all []string
	for _, source := range seen {
		all = append(all, source)
	}
	sort.Strings(all)
	switch len(all) {
	case 0:
		return "", nil
	case 1:
		return registry.Scheme + all[0], nil
	}
	return "", fmt.Errorf("the lockfile's blocks were chosen from %d different indexes (%s), so name the one to read with -index",
		len(all), strings.Join(all, ", "))
}

// lockedIndexAt is lockedIndex for a lockfile that may not exist yet.
func lockedIndexAt(path string) (string, error) {
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	lock, err := doc.LoadLock(path)
	if err != nil {
		return "", err
	}
	return lockedIndex(lock)
}

// indexCmd publishes the index. Reading it back is not a command of its
// own: every command that takes -index takes a registry reference.
func indexCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "push" {
		fmt.Fprintln(stderr, "bricsen index: the one thing to do with it is \"bricsen index push\"")
		return 2
	}
	fs := flag.NewFlagSet("bricsen index push", flag.ContinueOnError)
	fs.SetOutput(stderr)
	indexDir := fs.String("index", "", "the folder of manifests to publish (required)")
	signedDir := fs.String("attestations", "", "the folder of signed files (*.sigstore.json bundles) to publish with it")
	to := fs.String("to", "", "where to push it, as REGISTRY/NAME:TAG (required)")
	if code := parse(fs, args[1:], stderr); code >= 0 {
		return code
	}
	fail := func(v ...any) int {
		fmt.Fprintln(stderr, append([]any{"bricsen index push:"}, v...)...)
		return 2
	}
	if *indexDir == "" || *to == "" {
		return fail("-index and -to are required")
	}
	// An index the tool itself could not read is not published.
	index, err := doc.LoadIndex(*indexDir)
	if err != nil {
		return fail(err)
	}
	img, err := registry.Pack(*indexDir, *signedDir)
	if err != nil {
		return fail(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
	defer cancel()
	pinned, err := registry.Push(ctx, *to, img, registryOptions)
	if err != nil {
		return fail(err)
	}
	fmt.Fprintf(stderr, "pushed %d manifest(s) to %s\n", len(index), strings.TrimPrefix(*to, registry.Scheme))
	fmt.Fprintln(stdout, registry.Scheme+pinned)
	return 0
}

// loadNews reads what has been signed since the index a lockfile pins, for
// the gate to take from it what takes something away. from is the -news
// value: a registry index, a folder of signed bundles, "off", or empty for
// the newest index of the registry the pinned one came from. pinned is that
// index, or empty when the index was not read from a registry.
//
// problem says why the news could not be looked for. That is not an error:
// a build must be able to run without the registry, and is told.
func loadNews(from, unsigned, pinned string, trust func() (*root.TrustedRoot, error), notes io.Writer) (news []doc.Attestation, problem string, err error) {
	if unsigned != "" {
		if news, err = doc.LoadAttestations(unsigned); err != nil {
			return nil, "", err
		}
		fmt.Fprintln(notes, "warning: news was read unsigned. Nothing proves who wrote it. Do not rely on this result.")
	}
	if from == "off" {
		return news, "", nil
	}
	if from == "" {
		if pinned == "" {
			return news, "", nil
		}
		name, _, _ := strings.Cut(pinned, "@")
		from = registry.Scheme + name
	}
	dir := from
	if strings.HasPrefix(from, registry.Scheme) {
		cache, err := cacheDir()
		if err != nil {
			return news, err.Error(), nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
		defer cancel()
		got, err := registry.Fetch(ctx, from, cache, registryOptions)
		if err != nil {
			return news, err.Error(), nil
		}
		if got.Pinned == pinned || got.Signed == "" {
			// The pinned index is the newest, or the newest has nothing signed.
			return news, "", nil
		}
		fmt.Fprintf(notes, "news read from %s\n", got.Pinned)
		dir = got.Signed
	}
	trusted, err := trust()
	if err != nil {
		return nil, "", fmt.Errorf("could not load the Sigstore trusted root: %w", err)
	}
	got, err := signed.LoadDir(dir, trusted)
	if err != nil {
		return nil, "", err
	}
	return append(news, got.Attestations...), "", nil
}
