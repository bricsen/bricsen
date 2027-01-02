// Package registry packs the block index into one OCI artifact, pushes it to
// a registry and fetches it back.
//
// The artifact has one layer: a tar file holding index/ (the manifests) and
// signed/ (the Sigstore bundles). The same folders always pack to the same
// bytes, so the artifact's digest names one exact index. A fetch by digest
// is checked against that digest and kept in a cache, since it can never
// change. The cached copy is checked against the digest again each time it
// is used.
package registry

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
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

	// maxBytes and maxFiles bound what is packed and what a fetch will
	// unpack. The index is small text files; an artifact past these is not
	// an index. A fetched layer is held in memory while it is checked.
	maxBytes = 64 << 20
	maxFiles = 100_000

	done = ".complete"
	// keptManifest and keptLayer are the artifact's manifest and its layer
	// as they were fetched, kept beside the unpacked files.
	keptManifest = ".manifest.json"
	keptLayer    = ".layer.tar"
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
			// Nothing is packed that a fetch would then refuse.
			name := as + "/" + filepath.ToSlash(rel)
			if !validPath(name) {
				return fmt.Errorf("%s cannot go in the index: its path has a part that not every system can hold", p)
			}
			total++
			if total > maxFiles {
				return fmt.Errorf("more than %d files, which is more than an index may hold", maxFiles)
			}
			if err := tw.WriteHeader(&tar.Header{
				Typeflag: tar.TypeReg, Name: name,
				Mode: 0o644, Size: int64(len(data)), Format: tar.FormatPAX,
			}); err != nil {
				return err
			}
			if _, err := tw.Write(data); err != nil {
				return err
			}
			if buf.Len() > maxBytes {
				return fmt.Errorf("more than %d bytes, which is more than an index may hold", maxBytes)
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
	if buf.Len() > maxBytes {
		return nil, fmt.Errorf("more than %d bytes, which is more than an index may hold", maxBytes)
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
		remote.WithTransport(httpsOnly{remote.DefaultTransport}),
	}, o.Remote...)
}

// httpsOnly refuses plain http to any host but this machine. The registry
// client falls back to http for hosts on a private network when https
// fails, and would then send credentials and take an index unprotected.
type httpsOnly struct{ next http.RoundTripper }

func (t httpsOnly) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" && !loopback(req.URL.Hostname()) {
		return nil, fmt.Errorf("refusing to talk to %s without https", req.URL.Host)
	}
	return t.next.RoundTrip(req)
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Parse reads a registry reference, with or without the oci:// in front.
func Parse(ref string) (name.Reference, error) {
	r, err := name.ParseReference(strings.TrimPrefix(ref, Scheme))
	if err != nil {
		return nil, fmt.Errorf("%q is not a registry reference: %w", ref, err)
	}
	return r, nil
}

// Pinned reads a reference that must carry a digest. It returns the digest,
// and the reference in its one plain spelling, with no tag.
func Pinned(ref string) (digest, plain string, err error) {
	r, err := Parse(ref)
	if err != nil {
		return "", "", err
	}
	d, ok := r.(name.Digest)
	if !ok {
		return "", "", fmt.Errorf("%q does not pin an index by its digest", ref)
	}
	return d.DigestStr(), d.Context().Digest(d.DigestStr()).String(), nil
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
	if ok {
		// In its one plain spelling, without any tag that came with it.
		pinned = r.Context().Digest(pinned.DigestStr())
	} else {
		d, err := remote.Head(r, o.remote(ctx)...)
		if err != nil {
			return nil, fmt.Errorf("could not find %s: %w", r, err)
		}
		pinned = r.Context().Digest(d.Digest.String())
	}
	// The folder is named by the registry as well as the digest. The same
	// bytes are the same index wherever they are kept, but a caller that
	// reads one registry only must not be answered from the cache with an
	// index that an earlier command fetched from another.
	// The registry goes in as a digest of its name, so the folder's name
	// has one length however long the registry's is.
	place := sha256.Sum256([]byte(pinned.Context().Name()))
	dir := filepath.Join(cacheDir, hex.EncodeToString(place[:8])+"-"+strings.ReplaceAll(pinned.DigestStr(), ":", "-"))
	// A copy in the cache is checked against the digest every time it is
	// used, down to each file. The cache is a folder like any other: a
	// build service may restore it from an earlier run, and anything that
	// can write there could otherwise change an index that is named by its
	// digest. A copy that does not check out is fetched again.
	if err := intact(dir, pinned.DigestStr()); err != nil {
		if err := os.RemoveAll(dir); err != nil {
			return nil, err
		}
		if err := download(pinned, dir, o.remote(ctx)); err != nil {
			return nil, fmt.Errorf("could not fetch %s: %w", pinned, err)
		}
		if err := intact(dir, pinned.DigestStr()); err != nil {
			return nil, fmt.Errorf("the copy of %s in the cache does not match its digest: %w", pinned, err)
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
	// The layer's digest is checked only when it has been read to its end,
	// and a tar file can end before its bytes do. So all of it is read, and
	// checked, before any of it is unpacked.
	layer, err := io.ReadAll(io.LimitReader(rc, maxBytes+1))
	if err != nil {
		return err
	}
	if len(layer) > maxBytes {
		return fmt.Errorf("it is larger than %d bytes", maxBytes)
	}
	if err := unpack(bytes.NewReader(layer), tmp); err != nil {
		return err
	}
	// The manifest and the layer are kept as they came, so that the copy
	// can be checked against the digest again whenever it is used.
	raw, err := img.RawManifest()
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, keptManifest), raw, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, keptLayer), layer, 0o644); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(tmp, IndexDir)); err != nil {
		return errors.New("it holds no index/ folder")
	}
	if err := os.WriteFile(filepath.Join(tmp, done), nil, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, dir); err != nil {
		// Another process may have put the same index there first. The
		// caller checks whatever is there against the digest.
		if _, ok := os.Stat(filepath.Join(dir, done)); ok == nil {
			return nil
		}
		return err
	}
	return nil
}

// intact checks a cached index against the digest it is kept under: the
// manifest kept with it has that digest, the layer kept with it has the
// digest that manifest gives, and index/ and signed/ hold exactly the
// layer's files, byte for byte, with nothing added and no links.
func intact(dir, digest string) error {
	if _, err := os.Stat(filepath.Join(dir, done)); err != nil {
		return err
	}
	raw, err := os.ReadFile(filepath.Join(dir, keptManifest))
	if err != nil {
		return err
	}
	if sum(raw) != digest {
		return errors.New("the manifest kept with it is not the one the digest names")
	}
	m, err := v1.ParseManifest(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	if m.Config.MediaType != ConfigType || len(m.Layers) != 1 || m.Layers[0].MediaType != LayerType {
		return errors.New("it is not a Bricsen index")
	}
	layer, err := readUpTo(filepath.Join(dir, keptLayer), maxBytes)
	if err != nil {
		return err
	}
	if sum(layer) != m.Layers[0].Digest.String() {
		return errors.New("the layer kept with it is not the one its manifest names")
	}
	want := map[string]string{}
	tr := tar.NewReader(bytes.NewReader(layer))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxBytes+1))
		if err != nil {
			return err
		}
		want[h.Name] = sum(data)
	}
	seen := 0
	for _, top := range []string{IndexDir, SignedDir} {
		root := filepath.Join(dir, top)
		info, err := os.Lstat(root)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("%s is not a folder", top)
		}
		err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(dir, p)
			if err != nil {
				return err
			}
			name := filepath.ToSlash(rel)
			if !d.Type().IsRegular() {
				return fmt.Errorf("%s is not a plain file", name)
			}
			data, err := readUpTo(p, maxBytes)
			if err != nil {
				return err
			}
			if was, ok := want[name]; !ok || was != sum(data) {
				return fmt.Errorf("%s is not as the index holds it", name)
			}
			seen++
			return nil
		})
		if err != nil {
			return err
		}
	}
	if seen != len(want) {
		return errors.New("files of the index are missing from it")
	}
	return nil
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// readUpTo reads a file that must not be larger than limit bytes.
func readUpTo(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return data, nil
}

// validPath says whether name may be a file in the artifact: a clean path
// inside index/ or signed/, with nothing in it that would mean another
// place on some system.
func validPath(name string) bool {
	top, _, inside := strings.Cut(name, "/")
	return inside && (top == IndexDir || top == SignedDir) && path.Clean(name) == name &&
		fs.ValidPath(name) && !strings.ContainsAny(name, `\:`)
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
		clean := h.Name
		if !validPath(clean) {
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
