// Package registry packs the block index into one OCI artifact, pushes it to
// a registry and fetches it back.
//
// The artifact has one layer: a tar file holding index/ (the manifests) and
// signed/ (the Sigstore bundles). The same folders always pack to the same
// bytes, so the artifact's digest names one exact index. A fetch by digest
// is checked against that digest and kept in a cache, since it can never
// change.
package registry

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

const (
	// Scheme marks an -index value as a registry reference, not a folder.
	Scheme = "oci://"

	// ConfigType and LayerType mark the artifact as a Bricsen index, so that
	// some other image is refused instead of unpacked.
	ConfigType types.MediaType = "application/vnd.bricsen.index.v0+json"
	LayerType  types.MediaType = "application/vnd.bricsen.index.v0.tar"

	// IndexDir and SignedDir are the two folders inside the artifact.
	IndexDir  = "index"
	SignedDir = "signed"

	// maxBytes and maxFiles bound what a fetch will unpack. The index is
	// small text files; an artifact past these is not an index.
	maxBytes = 256 << 20
	maxFiles = 100_000

	done = ".complete"
)

// Pack builds the artifact from a folder of manifests and, if signedDir is
// not empty, a folder of signed bundles. The result depends only on the
// files' paths and bytes.
func Pack(indexDir, signedDir string) (v1.Image, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	total := 0
	add := func(dir, as string) error {
		var files []string
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.Type().IsRegular() {
				files = append(files, p)
			} else if !d.IsDir() {
				return fmt.Errorf("%s is not a plain file, so it cannot go in the index", p)
			}
			return nil
		})
		if err != nil {
			return err
		}
		sort.Strings(files)
		for _, p := range files {
			rel, err := filepath.Rel(dir, p)
			if err != nil {
				return err
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			total++
			if err := tw.WriteHeader(&tar.Header{
				Typeflag: tar.TypeReg, Name: path.Join(as, filepath.ToSlash(rel)),
				Mode: 0o644, Size: int64(len(data)), Format: tar.FormatPAX,
			}); err != nil {
				return err
			}
			if _, err := tw.Write(data); err != nil {
				return err
			}
		}
		return nil
	}
	if err := add(indexDir, IndexDir); err != nil {
		return nil, err
	}
	if total == 0 {
		return nil, fmt.Errorf("%s holds no files", indexDir)
	}
	if signedDir != "" {
		if err := add(signedDir, SignedDir); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	img := mutate.ConfigMediaType(mutate.MediaType(empty.Image, types.OCIManifestSchema1), ConfigType)
	return mutate.AppendLayers(img, static.NewLayer(buf.Bytes(), LayerType))
}

// Options are for tests. The zero value talks to registries as a person's
// own tools do: over https, with the credentials Docker has, if any.
type Options struct {
	Remote []remote.Option
}

func (o Options) remote(ctx context.Context) []remote.Option {
	return append([]remote.Option{
		remote.WithContext(ctx), remote.WithAuthFromKeychain(authn.DefaultKeychain),
	}, o.Remote...)
}

// Parse reads a registry reference, with or without the oci:// in front.
func Parse(ref string) (name.Reference, error) {
	r, err := name.ParseReference(strings.TrimPrefix(ref, Scheme))
	if err != nil {
		return nil, fmt.Errorf("%q is not a registry reference: %w", ref, err)
	}
	return r, nil
}

// Push sends the artifact to ref, which names a tag, and returns the
// reference that pins what was pushed by its digest.
func Push(ctx context.Context, ref string, img v1.Image, o Options) (string, error) {
	r, err := Parse(ref)
	if err != nil {
		return "", err
	}
	if _, pinned := r.(name.Digest); pinned {
		return "", errors.New("push to a tag, not a digest: the digest comes from what is pushed")
	}
	if err := remote.Write(r, img, o.remote(ctx)...); err != nil {
		return "", fmt.Errorf("could not push to %s: %w", r, err)
	}
	d, err := img.Digest()
	if err != nil {
		return "", err
	}
	return r.Context().Digest(d.String()).String(), nil
}

// Fetched is an index that was fetched, unpacked on disk.
type Fetched struct {
	// Pinned is the reference with the artifact's digest, such as
	// ghcr.io/bricsen/index@sha256:…. It names this exact index for good.
	Pinned string
	// Index is the folder of manifests. Signed is the folder of signed
	// bundles, or empty when the artifact has none.
	Index, Signed string
}

// Fetch gets the index at ref and unpacks it under cacheDir. A tag is first
// asked of the registry; a digest already in the cache needs no network.
func Fetch(ctx context.Context, ref, cacheDir string, o Options) (*Fetched, error) {
	r, err := Parse(ref)
	if err != nil {
		return nil, err
	}
	pinned, ok := r.(name.Digest)
	if !ok {
		d, err := remote.Head(r, o.remote(ctx)...)
		if err != nil {
			return nil, fmt.Errorf("could not find %s: %w", r, err)
		}
		pinned = r.Context().Digest(d.Digest.String())
	}
	// The folder is named by the digest alone: the same bytes are the same
	// index, whichever registry served them.
	dir := filepath.Join(cacheDir, strings.ReplaceAll(pinned.DigestStr(), ":", "-"))
	if _, err := os.Stat(filepath.Join(dir, done)); err != nil {
		if err := download(pinned, dir, o.remote(ctx)); err != nil {
			return nil, fmt.Errorf("could not fetch %s: %w", pinned, err)
		}
	}
	out := &Fetched{Pinned: pinned.String(), Index: filepath.Join(dir, IndexDir)}
	if st, err := os.Stat(filepath.Join(dir, SignedDir)); err == nil && st.IsDir() {
		out.Signed = filepath.Join(dir, SignedDir)
	}
	return out, nil
}

// download unpacks the artifact beside dir and moves it into place only when
// it is whole, so a fetch that stops halfway leaves nothing that looks like
// an index.
func download(ref name.Digest, dir string, opts []remote.Option) error {
	// remote.Image checks the manifest against the digest asked for, and
	// each layer against the digest the manifest gives it, as it is read.
	img, err := remote.Image(ref, opts...)
	if err != nil {
		return err
	}
	m, err := img.Manifest()
	if err != nil {
		return err
	}
	if m.Config.MediaType != ConfigType || len(m.Layers) != 1 || m.Layers[0].MediaType != LayerType {
		return errors.New("it is not a Bricsen index")
	}
	if m.Layers[0].Size > maxBytes {
		return fmt.Errorf("it is larger than %d bytes", maxBytes)
	}
	layers, err := img.Layers()
	if err != nil {
		return err
	}
	rc, err := layers[0].Compressed()
	if err != nil {
		return err
	}
	defer rc.Close()

	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(dir), ".fetch-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := unpack(io.LimitReader(rc, maxBytes+1), tmp); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(tmp, IndexDir)); err != nil {
		return errors.New("it holds no index/ folder")
	}
	if err := os.WriteFile(filepath.Join(tmp, done), nil, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, dir); err != nil {
		// Another process may have put the same index there first. It is
		// the same bytes, so that one will do.
		if _, ok := os.Stat(filepath.Join(dir, done)); ok == nil {
			return nil
		}
		return err
	}
	return nil
}

// unpack writes the tar file's plain files under dir. It takes nothing but
// plain files inside index/ and signed/: no links, no devices, and no path
// that leaves the folder.
func unpack(r io.Reader, dir string) error {
	tr := tar.NewReader(r)
	var files, size int64
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if h.Typeflag == tar.TypeDir {
			continue
		}
		if h.Typeflag != tar.TypeReg {
			return fmt.Errorf("%q is not a plain file", h.Name)
		}
		clean := path.Clean(h.Name)
		top, _, inside := strings.Cut(clean, "/")
		if clean != h.Name || !inside || (top != IndexDir && top != SignedDir) || !fs.ValidPath(clean) ||
			strings.ContainsAny(clean, `\:`) {
			return fmt.Errorf("%q is not a path inside index/ or signed/", h.Name)
		}
		files++
		size += h.Size
		if files > maxFiles || size > maxBytes || h.Size < 0 {
			return errors.New("it holds more than an index would")
		}
		to := filepath.Join(dir, filepath.FromSlash(clean))
		if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
			return err
		}
		f, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return err
		}
		_, err = io.Copy(f, tr)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	}
}
