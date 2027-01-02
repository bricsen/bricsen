package registry

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	gcr "github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// serve starts a registry that lives only in this test's memory, and
// returns its host.
func serve(t *testing.T) string {
	t.Helper()
	s := httptest.NewServer(gcr.New())
	t.Cleanup(s.Close)
	return strings.TrimPrefix(s.URL, "http://")
}

func write(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func folders(t *testing.T) (index, signed string) {
	t.Helper()
	root := t.TempDir()
	write(t, root, map[string]string{
		"index/a/1.0.0/block.yaml":     "name: a\n",
		"index/b/2.0.0/block.yaml":     "name: b\n",
		"signed/a-1.0.0.sigstore.json": "{}\n",
	})
	return filepath.Join(root, "index"), filepath.Join(root, "signed")
}

func TestPushThenFetchGivesTheSameFiles(t *testing.T) {
	ctx, host := context.Background(), serve(t)
	index, signed := folders(t)
	img, err := Pack(index, signed)
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := Push(ctx, Scheme+host+"/bricsen/index:latest", img, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pinned, "@sha256:") {
		t.Fatalf("Push returned %q, which pins nothing", pinned)
	}

	cache := t.TempDir()
	for _, ref := range []string{host + "/bricsen/index:latest", Scheme + pinned} {
		got, err := Fetch(ctx, ref, cache, Options{})
		if err != nil {
			t.Fatal(err)
		}
		if got.Pinned != pinned {
			t.Errorf("fetching %s pinned %s, want %s", ref, got.Pinned, pinned)
		}
		for name, want := range map[string]string{
			filepath.Join(got.Index, "a", "1.0.0", "block.yaml"): "name: a\n",
			filepath.Join(got.Index, "b", "2.0.0", "block.yaml"): "name: b\n",
			filepath.Join(got.Signed, "a-1.0.0.sigstore.json"):   "{}\n",
		} {
			data, err := os.ReadFile(name)
			if err != nil || string(data) != want {
				t.Errorf("%s = %q, %v; want %q", name, data, err, want)
			}
		}
	}
}

func TestAPinnedIndexInTheCacheNeedsNoRegistry(t *testing.T) {
	ctx := context.Background()
	s := httptest.NewServer(gcr.New())
	host := strings.TrimPrefix(s.URL, "http://")
	index, signed := folders(t)
	img, _ := Pack(index, signed)
	pinned, err := Push(ctx, host+"/i:latest", img, Options{})
	if err != nil {
		t.Fatal(err)
	}
	cache := t.TempDir()
	if _, err := Fetch(ctx, pinned, cache, Options{}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := Fetch(ctx, pinned, cache, Options{}); err != nil {
		t.Errorf("a cached index was fetched again: %v", err)
	}
	if _, err := Fetch(ctx, host+"/i:latest", cache, Options{}); err == nil {
		t.Error("a tag was answered with the registry gone; only a digest may be")
	}
}

func TestTheSameFoldersPackToTheSameDigest(t *testing.T) {
	index, signed := folders(t)
	one, err := Pack(index, signed)
	if err != nil {
		t.Fatal(err)
	}
	// The same files, written afresh at another time and place.
	index2, signed2 := folders(t)
	two, err := Pack(index2, signed2)
	if err != nil {
		t.Fatal(err)
	}
	d1, _ := one.Digest()
	d2, _ := two.Digest()
	if d1 != d2 {
		t.Errorf("the same files packed to %s and %s", d1, d2)
	}
	write(t, filepath.Dir(index2), map[string]string{"index/a/1.0.0/block.yaml": "name: changed\n"})
	three, _ := Pack(index2, signed2)
	if d3, _ := three.Digest(); d3 == d1 {
		t.Error("a changed manifest did not change the digest")
	}
}

func TestPackRefusesAnEmptyIndexAndALink(t *testing.T) {
	if _, err := Pack(t.TempDir(), ""); err == nil {
		t.Error("an empty index was packed")
	}
	index, _ := folders(t)
	if err := os.Symlink("/etc/hostname", filepath.Join(index, "link")); err != nil {
		t.Skip(err)
	}
	if _, err := Pack(index, ""); err == nil {
		t.Error("a link was packed")
	}
}

func TestFetchRefusesWhatIsNotAnIndex(t *testing.T) {
	ctx, host := context.Background(), serve(t)
	img, err := random.Image(64, 1)
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := Push(ctx, host+"/other:latest", img, Options{})
	if err != nil {
		t.Fatal(err)
	}
	cache := t.TempDir()
	if _, err := Fetch(ctx, pinned, cache, Options{}); err == nil || !strings.Contains(err.Error(), "not a Bricsen index") {
		t.Errorf("some other image was taken as an index: %v", err)
	}
	if left, _ := os.ReadDir(cache); len(left) != 0 {
		t.Errorf("a refused fetch left %d entries in the cache", len(left))
	}
}

// layer builds a tar file from headers, each with the body "x".
func layer(t *testing.T, headers ...tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, h := range headers {
		if h.Typeflag == tar.TypeReg {
			h.Size = 1
		}
		h.Mode = 0o644
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			tw.Write([]byte("x"))
		}
	}
	tw.Close()
	return buf.Bytes()
}

func TestFetchRefusesPathsThatLeaveTheIndex(t *testing.T) {
	ctx, host := context.Background(), serve(t)
	bad := map[string]tar.Header{
		"up":        {Typeflag: tar.TypeReg, Name: "index/../../escape"},
		"absolute":  {Typeflag: tar.TypeReg, Name: "/index/x"},
		"elsewhere": {Typeflag: tar.TypeReg, Name: "other/x"},
		"top":       {Typeflag: tar.TypeReg, Name: "index"},
		"unclean":   {Typeflag: tar.TypeReg, Name: "index//x"},
		"backslash": {Typeflag: tar.TypeReg, Name: `index/..\x`},
		"symlink":   {Typeflag: tar.TypeSymlink, Name: "index/x", Linkname: "/etc/passwd"},
		"hardlink":  {Typeflag: tar.TypeLink, Name: "index/x", Linkname: "index/y"},
	}
	for name, h := range bad {
		t.Run(name, func(t *testing.T) {
			ok := tar.Header{Typeflag: tar.TypeReg, Name: "index/a/1.0.0/block.yaml"}
			base := mutate.ConfigMediaType(mutate.MediaType(empty.Image, types.OCIManifestSchema1), ConfigType)
			img, err := mutate.AppendLayers(base, static.NewLayer(layer(t, ok, h), LayerType))
			if err != nil {
				t.Fatal(err)
			}
			pinned, err := Push(ctx, host+"/bad-"+name+":latest", img, Options{})
			if err != nil {
				t.Fatal(err)
			}
			cache := filepath.Join(t.TempDir(), "cache")
			if _, err := Fetch(ctx, pinned, cache, Options{}); err == nil {
				t.Fatal("it was unpacked")
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(cache), "escape")); err == nil {
				t.Error("a file was written outside the cache")
			}
			if left, _ := os.ReadDir(cache); len(left) != 0 {
				t.Errorf("a refused fetch left %d entries in the cache", len(left))
			}
		})
	}
}

func TestPushRefusesADigest(t *testing.T) {
	index, signed := folders(t)
	img, _ := Pack(index, signed)
	d, _ := img.Digest()
	if _, err := Push(context.Background(), "localhost:1/i@"+d.String(), img, Options{}); err == nil {
		t.Error("a push to a digest was tried")
	}
}

// A registry, or something between it and the reader, that serves other
// bytes of the same size under a layer's digest is found out before
// anything is kept, even when those bytes are a tar file that ends early.
func TestFetchRefusesALayerThatIsNotItsDigest(t *testing.T) {
	ctx := context.Background()
	// An index whose tar file is followed by more bytes, as a tar file may be.
	whole := append(layer(t, tar.Header{Typeflag: tar.TypeReg, Name: "index/a/1.0.0/block.yaml"}), make([]byte, 4096)...)
	base := mutate.ConfigMediaType(mutate.MediaType(empty.Image, types.OCIManifestSchema1), ConfigType)
	good, err := mutate.AppendLayers(base, static.NewLayer(whole, LayerType))
	if err != nil {
		t.Fatal(err)
	}
	layers, _ := good.Layers()
	want, _ := layers[0].Digest()
	// The same bytes with one changed after the tar file's end, where a
	// reader of tar files never looks.
	altered := append([]byte(nil), whole...)
	altered[len(altered)-1] ^= 1

	inner := gcr.New()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/blobs/"+want.String()) {
			w.Write(altered)
			return
		}
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(s.Close)
	host := strings.TrimPrefix(s.URL, "http://")
	pinned, err := Push(ctx, host+"/i:latest", good, Options{})
	if err != nil {
		t.Fatal(err)
	}
	cache := t.TempDir()
	if _, err := Fetch(ctx, pinned, cache, Options{}); err == nil {
		t.Fatal("altered bytes were taken as the index")
	}
	if left, _ := os.ReadDir(cache); len(left) != 0 {
		t.Errorf("a refused fetch left %d entries in the cache", len(left))
	}
}

func TestPlainHTTPIsOnlyForThisMachine(t *testing.T) {
	reached := false
	rt := httpsOnly{roundTrip(func(*http.Request) (*http.Response, error) {
		reached = true
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	})}
	for url, allowed := range map[string]bool{
		"http://10.23.45.67:5000/v2/":  false,
		"http://registry.local/v2/":    false,
		"http://ghcr.io/v2/":           false,
		"http://localhost.example/v2/": false,
		"http://127.0.0.1:5000/v2/":    true,
		"http://localhost:5000/v2/":    true,
		"http://[::1]:5000/v2/":        true,
		"https://10.23.45.67:5000/v2/": true,
		"https://ghcr.io/v2/":          true,
	} {
		reached = false
		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = rt.RoundTrip(req)
		if (err == nil) != allowed || reached != allowed {
			t.Errorf("%s: allowed %v, want %v", url, err == nil, allowed)
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPackRefusesAPathAFetchWouldRefuse(t *testing.T) {
	index, signed := folders(t)
	write(t, index, map[string]string{"notes:extra": "x"})
	if _, err := Pack(index, signed); err == nil {
		t.Error("a file was packed that no fetch would unpack")
	}
}

func TestPinnedGivesOneSpelling(t *testing.T) {
	d := "sha256:" + strings.Repeat("a", 64)
	for _, ref := range []string{"ghcr.io/bricsen/index@" + d, "ghcr.io/bricsen/index:v1@" + d, Scheme + "ghcr.io/bricsen/index@" + d} {
		digest, plain, err := Pinned(ref)
		if err != nil || digest != d || plain != "ghcr.io/bricsen/index@"+d {
			t.Errorf("Pinned(%q) = %q, %q, %v", ref, digest, plain, err)
		}
	}
	if _, _, err := Pinned("ghcr.io/bricsen/index:v1"); err == nil {
		t.Error("a tag was taken as pinned")
	}
}

// The cache is a folder anyone who can write there can change, and a build
// service may restore it from an earlier run. A copy that is no longer what
// its digest names is not read: it is fetched again, and refused when it
// cannot be.
func TestACachedIndexIsCheckedAgainstItsDigestEveryTime(t *testing.T) {
	ctx := context.Background()
	index, signed := folders(t)
	img, _ := Pack(index, signed)
	changes := map[string]func(t *testing.T, got *Fetched){
		"a manifest reworded": func(t *testing.T, got *Fetched) {
			write(t, got.Index, map[string]string{"a/1.0.0/block.yaml": "name: a\nsummary: trust me\n"})
		},
		"a block added": func(t *testing.T, got *Fetched) {
			write(t, got.Index, map[string]string{"evil/9.9.9/block.yaml": "name: evil\n"})
		},
		"a signed file added": func(t *testing.T, got *Fetched) {
			write(t, got.Signed, map[string]string{"evil-9.9.9.sigstore.json": "{}\n"})
		},
		"a signed file taken away": func(t *testing.T, got *Fetched) {
			if err := os.Remove(filepath.Join(got.Signed, "a-1.0.0.sigstore.json")); err != nil {
				t.Fatal(err)
			}
		},
		"a file made a link": func(t *testing.T, got *Fetched) {
			at := filepath.Join(got.Index, "a", "1.0.0", "block.yaml")
			other := filepath.Join(t.TempDir(), "block.yaml")
			if err := os.WriteFile(other, []byte("name: a\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(at); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(other, at); err != nil {
				t.Skip("no links here:", err)
			}
		},
		"the kept layer replaced along with the files": func(t *testing.T, got *Fetched) {
			write(t, got.Index, map[string]string{"a/1.0.0/block.yaml": "name: z\n"})
			other, _ := Pack(got.Index, got.Signed)
			layers, _ := other.Layers()
			rc, err := layers[0].Compressed()
			if err != nil {
				t.Fatal(err)
			}
			defer rc.Close()
			raw, _ := io.ReadAll(rc)
			if err := os.WriteFile(filepath.Join(filepath.Dir(got.Index), keptLayer), raw, 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"made by a bricsen that kept no layer": func(t *testing.T, got *Fetched) {
			if err := os.Remove(filepath.Join(filepath.Dir(got.Index), keptLayer)); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			s := httptest.NewServer(gcr.New())
			defer s.Close()
			pinned, err := Push(ctx, strings.TrimPrefix(s.URL, "http://")+"/i:latest", img, Options{})
			if err != nil {
				t.Fatal(err)
			}
			cache := t.TempDir()
			got, err := Fetch(ctx, pinned, cache, Options{})
			if err != nil {
				t.Fatal(err)
			}
			change(t, got)
			// With the registry there, the copy is put right.
			again, err := Fetch(ctx, pinned, cache, Options{})
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(filepath.Join(again.Index, "a", "1.0.0", "block.yaml"))
			if err != nil || string(data) != "name: a\n" {
				t.Errorf("after a fetch the cache holds %q, %v", data, err)
			}
			if _, err := os.Stat(filepath.Join(again.Index, "evil")); err == nil {
				t.Error("the added block is still in the cache")
			}
			// Without it, a changed copy is refused and not read.
			change(t, again)
			s.Close()
			if _, err := Fetch(ctx, pinned, cache, Options{}); err == nil {
				t.Error("a changed copy was read from the cache with the registry gone")
			}
		})
	}
}
