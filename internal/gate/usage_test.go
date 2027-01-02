package gate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bricsen/bricsen/internal/doc"
	"github.com/bricsen/bricsen/internal/project"
)

const (
	crateSum = "4f50569e424c72a5b49c9f321ca3ecde65f8eb362d4e4c97d651575eb6bec11f"
	imageSum = "sha256:1c74d06a0214bb81b427a4b1f975834664348aad8519b0a1b070b90a0db6fee7"
	registry = "registry+https://github.com/rust-lang/crates.io-index"
)

// usageInput is a project whose lockfile lists one block that comes in the
// given forms.
func usageInput(trust string, languages []string, artifacts ...doc.Artifact) *Input {
	in := input(trust)
	in.Index[0].Artifacts = artifacts
	in.Index[0].Block.Languages = languages
	in.Lock.Blocks[0].Artifact = artifacts[0]
	return in
}

func gitPackage(name, commit string) project.Package {
	return project.Package{Name: name, Version: "1.0.0", File: "Cargo.lock",
		Source: "git+https://example.test/repo.git?tag=v1#" + commit}
}

// cargo is a project with one Cargo.lock: its own package, which depends
// on all the others.
func cargo(pkgs ...project.Package) *project.Project {
	app := project.Package{Name: "app", Version: "0.1.0", File: "Cargo.lock"}
	for _, p := range pkgs {
		app.Deps = append(app.Deps, p.Name+" "+p.Version)
	}
	return &project.Project{Dir: "proj", CargoLocks: []string{"Cargo.lock"},
		Packages: append([]project.Package{app}, pkgs...), Digests: map[string]string{}}
}

func images(refs ...string) *project.Project {
	p := &project.Project{Dir: "proj", ImageFiles: []string{"deploy.yaml"}, Digests: map[string]string{}}
	for _, r := range refs {
		img := project.ParseImage(r)
		img.Where = "deploy.yaml:1"
		p.Images = append(p.Images, img)
		if img.Digest != "" {
			p.Digests[img.Digest] = img.Where
		}
	}
	return p
}

func codeList(fs []Finding) string {
	var out []string
	for _, f := range fs {
		out = append(out, string(f.Severity)+" "+f.Code)
	}
	return strings.Join(out, ", ")
}

var (
	crateA  = doc.Artifact{Type: "crate", Name: "rustls", Version: "0.23.49", Digest: "sha256:" + crateSum}
	imageA  = doc.Artifact{Type: "oci-image", Ref: "quay.io/cilium/cilium:v1.20.6", Digest: imageSum}
	tarball = doc.Artifact{Type: "archive", URL: "https://example.test/json-1.0.0.tar.gz", Digest: "sha256:aa"}
)

func TestABlockMustBeInTheProjectsFiles(t *testing.T) {
	rust := []string{"rust"}
	for _, c := range []struct {
		name      string
		in        *Input
		p         *project.Project
		want, say string
	}{
		{"a crate with the block's checksum", usageInput("open", rust, crateA),
			cargo(project.Package{Name: "rustls", Version: "0.23.49", Source: registry, Checksum: crateSum, File: "Cargo.lock"}), "", ""},
		{"the crate at another version", usageInput("open", rust, crateA),
			cargo(project.Package{Name: "rustls", Version: "0.23.40", Source: registry, Checksum: "bb", File: "Cargo.lock"}),
			"FAIL block-not-used", "the project has rustls 0.23.40 with checksum sha256:bb"},
		{"the version with other bytes", usageInput("open", rust, crateA),
			cargo(project.Package{Name: "rustls", Version: "0.23.49", Source: registry, Checksum: "bb", File: "Cargo.lock"}),
			"FAIL block-not-used", "with checksum"},
		{"a Cargo.lock without the crate", usageInput("open", rust, crateA),
			cargo(project.Package{Name: "openssl", Version: "0.10.0", Source: registry, Checksum: "cc", File: "Cargo.lock"}),
			"FAIL block-not-used", "Cargo.lock does not name the crate rustls"},
		{"a crate and no Cargo.lock", usageInput("trusted-only", rust, crateA), images(),
			"WARN block-use-unconfirmed", "the project has no Cargo.lock"},

		{"a package from the block's commit", usageInput("open", rust, tarball, artifact), cargo(gitPackage("json", "c0ffee")), "", ""},
		{"the package from another commit", usageInput("open", rust, tarball, artifact), cargo(gitPackage("json", "decaf")),
			"FAIL block-not-used", "from commit decaf"},
		{"a package of that name from a registry", usageInput("open", rust, tarball, artifact),
			cargo(project.Package{Name: "json", Version: "1.0.0", Source: registry, Checksum: "dd", File: "Cargo.lock"}),
			"FAIL block-not-used", "with checksum sha256:dd"},
		{"another package of the same commit", usageInput("open", rust, tarball, artifact), cargo(gitPackage("toml", "c0ffee")),
			"FAIL block-not-used", "no package named json"},
		{"a copy on disk", usageInput("open", rust, tarball, artifact),
			cargo(project.Package{Name: "json", Version: "1.0.0", File: "Cargo.lock"}),
			"WARN block-use-unconfirmed", "a copy on disk is not compared"},
		{"a Rust library the Cargo.lock does not name", usageInput("open", rust, tarball, artifact), cargo(),
			"FAIL block-not-used", "names no package from commit c0ffee"},
		{"a C library the Cargo.lock does not name", usageInput("trusted-only", []string{"c"}, artifact), cargo(),
			"WARN block-use-unconfirmed", "listed as source code"},
		{"an archive alone", usageInput("open", rust, tarball), cargo(),
			"WARN block-use-unconfirmed", "nothing the tool reads"},

		{"an image by the block's digest", usageInput("open", nil, imageA), images("mirror.test/cilium@" + imageSum), "", ""},
		{"the image by its tag", usageInput("open", nil, imageA), images("quay.io/cilium/cilium:v1.20.6"),
			"FAIL block-not-used", "A tag can be moved"},
		{"other images only", usageInput("open", nil, imageA, artifact), images("nats:2"),
			"FAIL block-not-used", "no Dockerfile or YAML file of the project names the image"},
		{"an image and no image files", usageInput("open", nil, imageA), cargo(),
			"WARN block-use-unconfirmed", "no Dockerfile"},
	} {
		got, _ := Used(c.in, c.p)
		if codeList(got) != c.want {
			t.Errorf("%s: %q, want %q\n%v", c.name, codeList(got), c.want, got)
		} else if c.say != "" && !strings.Contains(got[0].Message, c.say) {
			t.Errorf("%s: the message lacks %q:\n%s", c.name, c.say, got[0].Message)
		}
	}
}

// The digest alone counts: a Helm values file gives it on a line of its own.
func TestAnImageDigestOnItsOwnLineCounts(t *testing.T) {
	p := &project.Project{Dir: "proj", ImageFiles: []string{"values.yaml"}, Digests: map[string]string{imageSum: "values.yaml:4"}}
	if got, _ := Used(usageInput("trusted-only", nil, imageA), p); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

// A manifest other than the pinned one is not read for more forms of the
// block: the gate fails it, and this check goes by the lockfile's artifact.
func TestOnlyThePinnedManifestAddsArtifacts(t *testing.T) {
	in := usageInput("open", []string{"rust"}, tarball, artifact)
	in.Index[0].Digest = "sha256:other"
	got, _ := Used(in, cargo(gitPackage("json", "c0ffee")))
	if codeList(got) != "WARN block-use-unconfirmed" {
		t.Errorf("%v", got)
	}
}

func TestEveryDirectDependencyIsAccountedFor(t *testing.T) {
	serde := project.Package{Name: "serde", Version: "1.0.1", Source: registry, Checksum: "ee", File: "Cargo.lock"}
	block := gitPackage("json", "c0ffee")
	list := func(in *Input, dep, version string) *Input {
		in.Lock.Unvetted = append(in.Lock.Unvetted, struct {
			Dependency string `json:"dependency"`
			Version    string `json:"version"`
			Reason     string `json:"reason"`
		}{dep, version, "no block yet"})
		return in
	}
	for _, c := range []struct {
		name      string
		in        *Input
		p         *project.Project
		want, say string
		notes     int
	}{
		{"unlisted under trusted-only", usageInput("trusted-only", []string{"rust"}, artifact), cargo(block, serde),
			"FAIL dependency-unlisted", "neither a block nor listed", 0},
		{"unlisted under trusted-preferred", usageInput("trusted-preferred", []string{"rust"}, artifact), cargo(block, serde),
			"WARN dependency-unlisted", "Cargo.lock", 0},
		{"unlisted under open", usageInput("open", []string{"rust"}, artifact), cargo(block, serde), "", "", 1},
		{"listed", list(usageInput("trusted-only", []string{"rust"}, artifact), "serde", "1.0.1"), cargo(block, serde), "", "", 0},
		{"listed at another version", list(usageInput("trusted-only", []string{"rust"}, artifact), "serde", "1.0.0"), cargo(block, serde),
			"FAIL dependency-unlisted", "as version 1.0.0", 0},
		// The first check has failed it already.
		{"the block's name with other bytes", usageInput("trusted-only", []string{"rust"}, artifact), cargo(gitPackage("json", "decaf")),
			"FAIL block-not-used", "", 0},

		{"an unlisted image", usageInput("trusted-only", nil, imageA), images("x@"+imageSum, "nats:2.15.4", "nats:2.15.4"),
			"FAIL dependency-unlisted", "an image named in deploy.yaml:1", 0},
		{"an image listed by its short name", list(usageInput("trusted-only", nil, imageA), "nats", "2.15.4"),
			images("x@"+imageSum, "nats:2.15.4"), "", "", 0},
		{"an image listed by its full name", list(usageInput("trusted-only", nil, imageA), "docker.io/library/nats", "2.15.4"),
			images("x@"+imageSum, "nats:2.15.4"), "", "", 0},
		{"an image with tag and digest, listed by tag", list(usageInput("trusted-only", nil, imageA), "nats", "2.15.4"),
			images("x@"+imageSum, "nats:2.15.4@sha256:ff"), "", "", 0},
	} {
		got, notes := Used(c.in, c.p)
		if codeList(got) != c.want || len(notes) != c.notes {
			t.Errorf("%s: %q and %d note(s), want %q and %d\n%v %v", c.name, codeList(got), len(notes), c.want, c.notes, got, notes)
		} else if c.say != "" && !strings.Contains(got[0].Message, c.say) {
			t.Errorf("%s: the message lacks %q:\n%s", c.name, c.say, got[0].Message)
		}
	}
}

// What was not compared is said, and never passes for compared.
func TestWhatWasNotReadIsSaid(t *testing.T) {
	empty := &project.Project{Dir: "proj", Digests: map[string]string{}}
	got, _ := Used(usageInput("trusted-preferred", []string{"c"}, artifact), empty)
	if codeList(got) != "WARN block-use-unconfirmed, WARN dependencies-not-read" || !strings.Contains(got[1].Message, "found no Cargo.lock") {
		t.Errorf("%v", got)
	}
	got, notes := Used(usageInput("open", []string{"c"}, artifact), empty)
	if codeList(got) != "WARN block-use-unconfirmed" || len(notes) != 1 {
		t.Errorf("%v %v", got, notes)
	}
	p := cargo(gitPackage("json", "c0ffee"))
	p.NotRead = []string{"go.mod"}
	p.Unreadable = []string{"Dockerfile:1: ${BASE}"}
	got, _ = Used(usageInput("trusted-only", []string{"rust"}, artifact), p)
	if codeList(got) != "WARN dependencies-not-read" || !strings.Contains(got[0].Message, "go.mod") || !strings.Contains(got[0].Message, "${BASE}") {
		t.Errorf("%v", got)
	}
}

// What the blocks take of the dependencies is one package or one image
// each. Another version of a block's crate, or another tag of its image,
// is a dependency like any other.
func TestOnlyTheBlockItselfIsSpokenFor(t *testing.T) {
	block := project.Package{Name: "rustls", Version: "0.23.49", Source: registry, Checksum: crateSum, File: "Cargo.lock"}
	older := project.Package{Name: "rustls", Version: "0.21.0", Source: registry, Checksum: "bb", File: "Cargo.lock"}
	got, _ := Used(usageInput("trusted-only", []string{"rust"}, crateA), cargo(block, older))
	if codeList(got) != "FAIL dependency-unlisted" || got[0].Subject != "rustls 0.21.0" {
		t.Errorf("a second version of the crate: %v", got)
	}
	// With the block itself missing, the one finding names the other version.
	got, _ = Used(usageInput("trusted-only", []string{"rust"}, crateA), cargo(older))
	if codeList(got) != "FAIL block-not-used" {
		t.Errorf("only another version: %v", got)
	}
}

// The block's image named by its digest in one file does not answer for the
// same image named by other bytes in another: nothing reads which of the
// two is deployed. It fails at every level until the other is named by the
// block's digest or listed as a second image the project runs.
func TestABlocksImageBesideOtherBytesOfIt(t *testing.T) {
	both := func() *project.Project {
		return images("quay.io/cilium/cilium@"+imageSum, "quay.io/cilium/cilium:v1.0")
	}
	for _, trust := range []string{"trusted-only", "trusted-preferred", "open"} {
		got, notes := Used(usageInput(trust, nil, imageA), both())
		if codeList(got) != "FAIL block-beside-other-bytes" || !strings.Contains(got[0].Message, "quay.io/cilium/cilium:v1.0 (deploy.yaml:1)") || len(notes) != 0 {
			t.Errorf("%s: %v %v", trust, got, notes)
		}
	}
	in := usageInput("trusted-preferred", nil, imageA)
	in.Lock.Unvetted = append(in.Lock.Unvetted, struct {
		Dependency string `json:"dependency"`
		Version    string `json:"version"`
		Reason     string `json:"reason"`
	}{"quay.io/cilium/cilium", "v1.0", "the old one, until March"})
	if got, _ := Used(in, both()); len(got) != 0 {
		t.Errorf("listed as a second image: %v", got)
	}
	// The same image twice by the block's digest, under any tag, is the block.
	if got, _ := Used(usageInput("trusted-only", nil, imageA), images("quay.io/cilium/cilium@"+imageSum, "quay.io/cilium/cilium:v1.0@"+imageSum)); len(got) != 0 {
		t.Errorf("twice by the digest: %v", got)
	}
}

// A Cargo.lock that does not follow its Cargo.toml fails at every level:
// what it says of the blocks is about a build the project no longer makes.
func TestACargoLockThatDoesNotFollowCargoToml(t *testing.T) {
	for _, trust := range []string{"trusted-only", "trusted-preferred", "open"} {
		p := cargo(gitPackage("json", "c0ffee"))
		p.Stale = []string{"Cargo.toml asks for serde, and Cargo.lock does not have it among the dependencies of app"}
		got, _ := Used(usageInput(trust, []string{"rust"}, artifact), p)
		if codeList(got) != "FAIL cargo-lock-out-of-date" || !strings.Contains(got[0].Message, "asks for serde") {
			t.Errorf("%s: %v", trust, got)
		}
	}
}

// A block in two forms of different names fails once, and the finding names
// each package that it speaks for.
func TestAFindingNamesEveryPackageItSpeaksFor(t *testing.T) {
	git := doc.Artifact{Type: "git", Name: "rustls-core", Repo: "https://example.test/repo", Commit: "c0ffee"}
	older := project.Package{Name: "rustls", Version: "0.21.0", Source: registry, Checksum: "bb", File: "Cargo.lock"}
	other := project.Package{Name: "rustls-core", Version: "0.1.0", Source: "git+https://example.test/repo#bad", File: "Cargo.lock"}
	got, _ := Used(usageInput("trusted-only", []string{"rust"}, crateA, git), cargo(older, other))
	if codeList(got) != "FAIL block-not-used" {
		t.Fatalf("%v", got)
	}
	for _, want := range []string{"rustls 0.21.0", "rustls-core"} {
		if !strings.Contains(got[0].Message, want) {
			t.Errorf("the finding does not name %s: %s", want, got[0].Message)
		}
	}
}

// A block that comes as a crate and as a git commit keeps the warning for a
// copy on disk: the crate's checksum is not there to differ.
func TestACopyOnDiskWarnsWhateverFormsTheBlockHas(t *testing.T) {
	local := project.Package{Name: "rustls", Version: "0.23.49", File: "Cargo.lock"}
	git := doc.Artifact{Type: "git", Name: "rustls", Repo: "https://example.test/repo", Commit: "c0ffee"}
	for name, forms := range map[string][]doc.Artifact{"crate": {crateA}, "crate and git": {crateA, git}, "git and crate": {git, crateA}} {
		got, _ := Used(usageInput("open", []string{"rust"}, forms...), cargo(local))
		if codeList(got) != "WARN block-use-unconfirmed" || !strings.Contains(got[0].Message, "a copy on disk is not compared") {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// Cargo does not build a C library, so a Cargo package of its name is
// neither the block nor proof of other bytes.
func TestACargoPackageNamedLikeACLibrary(t *testing.T) {
	same := project.Package{Name: "json", Version: "1.0.0", Source: registry, Checksum: "dd", File: "Cargo.lock"}
	got, _ := Used(usageInput("trusted-only", []string{"c"}, artifact), cargo(same))
	if codeList(got) != "WARN block-use-unconfirmed, FAIL dependency-unlisted" || !strings.Contains(got[0].Message, "which Cargo does not build") {
		t.Errorf("%v", got)
	}
}

// A project can say that something outside its folder installs a block.
// That takes the place of the failure for a block its files do not name,
// and of nothing else.
func TestABlockMarkedAsInstalledElsewhere(t *testing.T) {
	marked := func(trust string, a doc.Artifact) *Input {
		in := usageInput(trust, []string{"rust"}, a)
		in.Lock.Blocks[0].InstalledElsewhere = &doc.Elsewhere{Reason: "the platform repository\ninstalls it"}
		return in
	}
	other := project.Package{Name: "tokio", Version: "1.0.0", Source: registry, Checksum: "cc", File: "Cargo.lock"}
	block := project.Package{Name: "rustls", Version: "0.23.49", Source: registry, Checksum: crateSum, File: "Cargo.lock"}
	older := project.Package{Name: "rustls", Version: "0.21.0", Source: registry, Checksum: "bb", File: "Cargo.lock"}
	for _, c := range []struct {
		name, trust string
		in          *Input
		p           *project.Project
		want, says  string
	}{
		{"not in the project's files", "trusted-preferred", marked("trusted-preferred", crateA), cargo(),
			"WARN block-installed-elsewhere", `"the platform repository installs it"`},
		{"the same under open", "open", marked("open", crateA), cargo(), "WARN block-installed-elsewhere", ""},
		{"the same under trusted-only", "trusted-only", marked("trusted-only", crateA), cargo(), "FAIL block-installed-elsewhere", ""},
		{"no file that could name it", "trusted-preferred", marked("trusted-preferred", imageA), cargo(),
			"WARN block-installed-elsewhere", ""},
		{"a copy on disk in the project", "trusted-preferred", marked("trusted-preferred", crateA),
			cargo(project.Package{Name: "rustls", Version: "0.21.0", File: "Cargo.lock"}),
			"WARN block-installed-elsewhere", "a copy on disk is not compared"},
		{"another version in the project", "trusted-preferred", marked("trusted-preferred", crateA), cargo(older),
			"FAIL block-not-used", "does not answer for what the project's own files install"},
		{"installed by the project after all", "trusted-only", marked("trusted-only", crateA), cargo(block),
			"WARN block-installed-here", "out of date"},
		{"another dependency is still asked for", "trusted-only", marked("trusted-only", crateA), cargo(other),
			"FAIL block-installed-elsewhere, FAIL dependency-unlisted", ""},
	} {
		got, _ := Used(c.in, c.p)
		if codeList(got) != c.want || !strings.Contains(got[0].Message, c.says) {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

// Two blocks can be two versions of one image. Neither is the other's
// unaccounted copy, whichever the lockfile lists first.
func TestTwoBlocksOfOneImage(t *testing.T) {
	const otherSum = "sha256:9999999999999999999999999999999999999999999999999999999999999999"
	in := usageInput("trusted-only", nil, imageA)
	older := doc.Artifact{Type: "oci-image", Ref: "quay.io/cilium/cilium:v1.19.0", Digest: otherSum}
	var m doc.IndexedManifest
	m.Block.Name, m.Block.Version, m.Digest = "older", "1.19.0", "sha256:manifest"
	m.Artifacts = []doc.Artifact{older}
	in.Index = append(in.Index, m)
	in.Lock.Blocks = append(in.Lock.Blocks, doc.LockedBlock{Name: "older", Version: "1.19.0", Artifact: older, ManifestDigest: m.Digest})
	got, _ := Used(in, images("quay.io/cilium/cilium@"+imageSum, "quay.io/cilium/cilium@"+otherSum))
	for _, f := range got {
		if f.Code == "block-beside-other-bytes" || f.Code == "dependency-unlisted" {
			t.Errorf("%v", f)
		}
	}
}

// The image a block failed beside is still a dependency that can be listed,
// and is reported once.
func TestTheImageBesideABlockCanBeListed(t *testing.T) {
	p := images("quay.io/cilium/cilium@"+imageSum, "quay.io/cilium/cilium:v1.0")
	in := usageInput("trusted-only", nil, imageA)
	if got, _ := Used(in, p); codeList(got) != "FAIL block-beside-other-bytes" {
		t.Errorf("%v", got)
	}
	deps := NotBlocks(in, p)
	if len(deps) != 1 || deps[0].Name != "quay.io/cilium/cilium" || deps[0].Version != "v1.0" || deps[0].Listed {
		t.Errorf("%+v", deps)
	}
}

// A mark that the block is installed elsewhere does not answer for other
// bytes of its image in the project's own files.
func TestInstalledElsewhereDoesNotCoverOtherBytes(t *testing.T) {
	in := usageInput("open", nil, imageA)
	in.Lock.Blocks[0].InstalledElsewhere = &doc.Elsewhere{Reason: "the platform repository installs it"}
	got, _ := Used(in, images("quay.io/cilium/cilium@"+imageSum, "quay.io/cilium/cilium:v1.0"))
	if codeList(got) != "FAIL block-beside-other-bytes, WARN block-installed-here" {
		t.Errorf("%v", got)
	}
}

// The block pulled from another registry is the block, and other bytes
// under that registry's name stand beside it as under its own.
func TestOtherBytesBesideAMirroredBlock(t *testing.T) {
	got, _ := Used(usageInput("trusted-preferred", nil, imageA), images("mirror.test/cilium@"+imageSum, "mirror.test/cilium:old"))
	if codeList(got) != "FAIL block-beside-other-bytes" || !strings.Contains(got[0].Message, "mirror.test/cilium:old") {
		t.Errorf("%v", got)
	}
}

// Other bytes of a block's image stand beside it also when both are named
// in values files, repository and digest as two fields, whether the file
// is YAML or a template read by line.
func TestOtherBytesBesideABlockNamedInTwoFields(t *testing.T) {
	const otherSum = "sha256:9999999999999999999999999999999999999999999999999999999999999999"
	for _, template := range []string{"", "{{- if .Values.on }}\n"} {
		dir := t.TempDir()
		for name, sum := range map[string]string{"a.yaml": imageSum, "b.yaml": otherSum} {
			text := template + "image:\n  repository: mirror.test/cilium\n  digest: " + sum + "\n"
			if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		p, err := project.Scan(dir)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := Used(usageInput("open", nil, imageA), p)
		if codeList(got) != "FAIL block-beside-other-bytes" {
			t.Errorf("template %q: %v (images %+v)", template, got, p.Images)
		}
	}
}
