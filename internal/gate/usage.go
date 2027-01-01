package gate

import (
	"fmt"
	"sort"
	"strings"

	"github.com/bricsen/bricsen/internal/doc"
	"github.com/bricsen/bricsen/internal/project"
)

// A lockfile says which blocks were chosen. Nothing in it makes the project
// install them: it could list a block that no file of the project names, or
// leave out a dependency that the project builds with. Used compares the
// lockfile with what the project's own files say.
//
// It shows that a block is installed, by the same bytes the lockfile pins.
// It does not show that the project's code calls it.

// found is what looking for one artifact in the project gave.
type found int

const (
	// unknown: nothing the tool reads could have named the artifact.
	unknown found = iota
	// absent: files that would name it were read, and they do not.
	absent
	// differs: the project has the same thing by other bytes.
	differs
	// there: the project names exactly the artifact.
	there
)

// Used returns what comparing the lockfile with the project's files found.
// Under "open", a dependency that is not accounted for is no finding, and
// the notes say how many there are.
func Used(in *Input, p *project.Project) (findings []Finding, notes []string) {
	findings, notes, _ = used(in, p)
	return findings, notes
}

// Dependency is a direct dependency of the project that is not a block.
type Dependency struct {
	// Name is what the lockfile lists it under, and Version the crate's
	// version or the image's tag or digest.
	Name, Version string
	// What and Where say what kind it is and which file names it.
	What, Where string
	// Listed says whether the lockfile has it under unvetted already.
	Listed bool
}

// NotBlocks returns the project's direct dependencies that no block of the
// lockfile accounts for, listed under unvetted or not, in the order the
// project's files give them. It is what Used asks about, whatever the
// trust level.
func NotBlocks(in *Input, p *project.Project) []Dependency {
	_, _, deps := used(in, p)
	return deps
}

func used(in *Input, p *project.Project) (findings []Finding, notes []string, deps []Dependency) {
	trust := in.Policy.Trust
	add := func(s Severity, code, subject, format string, args ...any) {
		if s != "" {
			findings = append(findings, Finding{s, code, subject, fmt.Sprintf(format, args...)})
		}
	}
	index := map[[2]string]*doc.IndexedManifest{}
	for i := range in.Index {
		m := &in.Index[i]
		index[[2]string{m.Block.Name, m.Block.Version}] = m
	}

	// What the blocks take of the project's dependencies, so that the second
	// check does not ask for them again: each package and image that is a
	// block, and each that the first check has failed by name. Each is one
	// package at one version from one source, or one image by one pin:
	// another version of a block's crate is a dependency like any other.
	taken := map[string]bool{}
	listed := map[string][]string{}
	for _, u := range in.Lock.Unvetted {
		listed[u.Dependency] = append(listed[u.Dependency], u.Version)
	}

	// A lockfile that does not follow its Cargo.toml says what the project
	// built once. Every answer below that comes from it would be about that
	// build, so it fails whatever the trust level.
	if len(p.Stale) > 0 {
		add(Fail, "cargo-lock-out-of-date", "project", "Cargo.lock does not follow Cargo.toml, so it does not say what the project builds: %s. "+
			"Let Cargo write it again (\"cargo update -w\", or any build without --locked), then run verify again",
			strings.Join(cap5(p.Stale), "; "))
	}

	formsOf := func(b *doc.LockedBlock) (artifacts []doc.Artifact, rust bool) {
		// The manifest names every form the block comes in. It is read only
		// when it is the one the lockfile pins: the gate fails any other.
		artifacts = []doc.Artifact{b.Artifact}
		if m := index[[2]string{b.Name, b.Version}]; m != nil && m.Digest == b.ManifestDigest {
			artifacts = m.Artifacts
			rust = contains(m.Block.Languages, "rust")
		}
		// An archive can never be found, so it is asked last and its answer
		// stands only when no other form of the block gave one.
		artifacts = append([]doc.Artifact(nil), artifacts...)
		sort.SliceStable(artifacts, func(i, j int) bool {
			return artifacts[i].Type != "archive" && artifacts[j].Type == "archive"
		})
		return artifacts, rust
	}
	// What is exactly some block is known before any block is asked what
	// stands beside it: two blocks can be two versions of one image, and
	// neither is the other's unaccounted copy.
	isBlock := map[string]bool{}
	for i := range in.Lock.Blocks {
		artifacts, rust := formsOf(&in.Lock.Blocks[i])
		for _, a := range artifacts {
			for _, key := range lookFor(p, in.Lock.Blocks[i].Name, a, rust).is {
				isBlock[key] = true
			}
		}
	}
	// What a block failed for beside it is not reported a second time as
	// unlisted. It stays among the dependencies, so that it can be listed.
	said := map[string]bool{}

	for i := range in.Lock.Blocks {
		b := &in.Lock.Blocks[i]
		name := b.Name + " " + b.Version
		artifacts, rust := formsOf(b)
		best, why := unknown, ""
		var named, whys []string
		var beside []project.Image
		for n, a := range artifacts {
			l := lookFor(p, b.Name, a, rust)
			beside = append(beside, l.beside...)
			for _, key := range l.is {
				taken[key] = true
			}
			if l.got > best || n == 0 {
				best, why = l.got, l.why
			}
			if l.got == differs {
				named = append(named, l.named...)
				whys = append(whys, l.why)
			}
		}
		// What goes by the block's name with other bytes is spoken for only
		// when the block failed for it, and the finding names it, in every
		// form of the block that differs.
		if best == differs {
			why = strings.Join(uniq(whys), "; ")
			for _, key := range named {
				taken[key] = true
			}
		}
		// The block's image is named, and so is the same image by other
		// bytes. Nothing here reads which of them is deployed, so a file
		// that nothing deploys could answer for the block while the project
		// runs the other. The other one has to be accounted for: as another
		// block, or listed as not vetted, it is a second image the project
		// says it runs. No mark on the entry answers for it.
		if best == there {
			var others []string
			for _, img := range beside {
				if isBlock[imageKey(img)] || imageListed(listed, img) {
					continue
				}
				said[imageKey(img)] = true
				others = append(others, img.Raw+" ("+img.Where+")")
			}
			if len(others) > 0 {
				add(Fail, "block-beside-other-bytes", name, "the project names this block's image by the digest the lockfile pins, and it also names the same image by other bytes: %s. "+
					"Nothing here reads which of them is deployed. Name the image by the block's digest there too, or, if the project does run both, list the other under unvetted",
					strings.Join(uniq(others), ", "))
			}
		}
		// A project may say that something outside its folder installs the
		// block. That answers only for a block its own files do not name:
		// one they name by other bytes still fails, and one they name
		// exactly has a mark that is out of date.
		if e := b.InstalledElsewhere; e != nil {
			reason := strings.Join(strings.Fields(e.Reason), " ")
			switch best {
			case there:
				add(Warn, "block-installed-here", name, "the lockfile says this block is installed elsewhere (%q), and the project's own files install it, "+
					"so the mark is out of date: take it off with \"bricsen resolve -lock\" and -installed-here", reason)
				continue
			case differs:
				why += fmt.Sprintf(". The lockfile says the block is installed elsewhere (%q), which does not answer for what the project's own files install", reason)
			default:
				// What could not be compared here is still said, such as
				// a copy on disk that the project builds with.
				seen := ""
				if best == unknown && why != "" {
					seen = ". In the project's own files: " + why
				}
				add(severity(trust, Fail, Warn, Warn), "block-installed-elsewhere", name,
					"the lockfile says something outside the project installs this block, and nothing here checks that it is the version and bytes the lockfile pins. The reason it gives: %q%s", reason, seen)
				continue
			}
		}
		switch best {
		case there:
		case differs, absent:
			add(Fail, "block-not-used", name, "the lockfile lists this block, and the project does not use it: %s", why)
		default:
			add(Warn, "block-use-unconfirmed", name, "could not confirm that the project uses this block: %s", why)
		}
	}

	// Every direct dependency is a block or is listed as not vetted.
	unlisted := 0
	missing := func(names []string, version, what, where string, quiet bool) {
		var other []string
		for _, n := range names {
			for _, v := range listed[n] {
				if v == version {
					deps = append(deps, Dependency{n, version, what, where, true})
					return
				}
				other = append(other, v)
			}
		}
		deps = append(deps, Dependency{names[0], version, what, where, false})
		if quiet {
			return
		}
		s := severity(trust, Fail, Warn, "")
		if s == "" {
			unlisted++
			return
		}
		msg := "is neither a block nor listed under unvetted in the lockfile"
		if len(other) > 0 {
			msg = "is not a block, and the lockfile lists it under unvetted as version " + strings.Join(other, ", ")
		}
		add(s, "dependency-unlisted", names[0]+" "+version, "%s in %s %s", what, where, msg)
	}
	for _, pkg := range p.Direct() {
		if taken[packageKey(pkg)] {
			continue
		}
		missing([]string{pkg.Name}, pkg.Version, "a direct dependency", pkg.File, false)
	}
	seen := map[string]bool{}
	for _, img := range p.Images {
		if taken[imageKey(img)] || seen[img.Repo+" "+img.Version()] {
			continue
		}
		seen[img.Repo+" "+img.Version()] = true
		names := []string{img.Name}
		if img.Repo != img.Name {
			names = append(names, img.Repo)
		}
		version := img.Version()
		if img.Digest != "" && img.Tag != "" {
			// Written with both, it may be listed by either.
			for _, n := range names {
				if containsVersion(listed[n], img.Tag) {
					version = img.Tag
				}
			}
		}
		missing(names, version, "an image named", img.Where, said[imageKey(img)])
	}

	// What could not be compared is said, so that silence means it was.
	var gaps []string
	if len(p.CargoLocks) == 0 && len(p.ImageFiles) == 0 {
		gaps = append(gaps, "found no Cargo.lock, Dockerfile or YAML file that names an image under "+p.Dir)
	}
	if len(p.NotRead) > 0 {
		gaps = append(gaps, "only Cargo.lock and image references are read so far, and not "+strings.Join(cap5(p.NotRead), ", "))
	}
	if len(p.Unreadable) > 0 {
		gaps = append(gaps, fmt.Sprintf("%d image reference(s) are written with a variable (%s)",
			len(p.Unreadable), strings.Join(cap5(p.Unreadable), ", ")))
	}
	if len(gaps) > 0 {
		msg := "some of the project's dependencies were not compared with the lockfile: " + strings.Join(gaps, "; ")
		if s := severity(trust, Warn, Warn, ""); s != "" {
			add(s, "dependencies-not-read", "project", "%s", msg)
		} else {
			notes = append(notes, msg)
		}
	}
	if unlisted > 0 {
		notes = append(notes, fmt.Sprintf("%d direct dependency(ies) are neither a block nor listed under unvetted in the lockfile", unlisted))
	}
	return findings, notes, deps
}

// imageListed says whether the lockfile lists an image under unvetted, by
// its name as written or its full repository, at its tag or its digest.
func imageListed(listed map[string][]string, img project.Image) bool {
	for _, n := range []string{img.Name, img.Repo} {
		for _, v := range listed[n] {
			if v == img.Version() || (img.Tag != "" && v == img.Tag) {
				return true
			}
		}
	}
	return false
}

func containsVersion(list []string, v string) bool { return contains(list, v) }

// cap5 keeps a message short: the first five, and how many more.
func cap5(list []string) []string {
	if len(list) <= 5 {
		return list
	}
	return append(append([]string(nil), list[:5]...), fmt.Sprintf("and %d more", len(list)-5))
}

// looked is what looking for one artifact of a block gave.
type looked struct {
	got found
	why string
	// is are the project's packages and images that are the artifact.
	is []string
	// named are those that go by the artifact's name with other bytes, and
	// that why names.
	named []string
	// beside are the images of the artifact's repository that the project
	// names by other bytes while it also names the artifact itself.
	beside []project.Image
}

func packageKey(p project.Package) string {
	return "package " + p.Name + " " + p.Version + " " + p.Source
}

func imageKey(i project.Image) string { return "image " + i.Repo + " " + i.Version() }

// lookFor says whether the project names one artifact of a block, and why.
// rust says that the block is a Rust library: only then does a Cargo.lock
// say whether the project has it.
func lookFor(p *project.Project, block string, a doc.Artifact, rust bool) looked {
	locks := strings.Join(p.CargoLocks, ", ")
	// A copy on disk has no checksum and no commit in Cargo.lock, so it is
	// neither the block nor shown to be something else.
	copies := func(pkgs []project.Package) bool {
		for _, pkg := range pkgs {
			if pkg.Source != "" {
				return false
			}
		}
		return len(pkgs) > 0
	}
	said := func(pkgs []project.Package) (text string, keys []string) {
		var all []string
		for _, pkg := range pkgs {
			all = append(all, describe(pkg))
			keys = append(keys, packageKey(pkg))
		}
		return strings.Join(uniq(all), ", "), keys
	}
	switch a.Type {
	case "crate":
		var is []string
		var others []project.Package
		for _, pkg := range p.Packages {
			if pkg.Name != a.Name {
				continue
			}
			if pkg.Version == a.Version && pkg.Checksum != "" && "sha256:"+pkg.Checksum == a.Digest {
				is = append(is, packageKey(pkg))
			} else {
				others = append(others, pkg)
			}
		}
		text, keys := said(others)
		switch {
		case len(is) > 0:
			return looked{got: there, is: is}
		case copies(others):
			return looked{got: unknown, why: fmt.Sprintf("Cargo.lock has %s, and a copy on disk is not compared with the crate %s %s",
				text, a.Name, a.Version)}
		case len(others) > 0:
			return looked{got: differs, named: keys, why: fmt.Sprintf("the block is the crate %s %s with checksum %s, and the project has %s",
				a.Name, a.Version, a.Digest, text)}
		case len(p.CargoLocks) > 0:
			return looked{got: absent, why: fmt.Sprintf("%s does not name the crate %s", locks, a.Name)}
		}
		return looked{why: fmt.Sprintf("it is the crate %s, and the project has no Cargo.lock", a.Name)}

	case "git":
		name := a.Name
		if name == "" {
			name = block
		}
		var is, siblings []string
		var others []project.Package
		for _, pkg := range p.Packages {
			repo, commit, isGit := pkg.Git()
			same := isGit && project.SameRepo(repo, a.Repo) && commit == a.Commit
			switch {
			case same && pkg.Name == name:
				is = append(is, packageKey(pkg))
			case same:
				siblings = append(siblings, pkg.Name)
			case pkg.Name == name:
				others = append(others, pkg)
			}
		}
		text, keys := said(others)
		switch {
		case len(is) > 0:
			return looked{got: there, is: is}
		case !rust && len(others) > 0:
			// A Cargo package of the same name says nothing of a library
			// that is not built by Cargo.
			return looked{why: fmt.Sprintf("it is listed as source code, commit %s of %s, which Cargo does not build. Cargo.lock has a package of the same name, %s, and that is not it",
				a.Commit, a.Repo, text)}
		case copies(others):
			return looked{why: fmt.Sprintf("Cargo.lock has %s, and a copy on disk is not compared with commit %s of %s",
				text, a.Commit, a.Repo)}
		case len(others) > 0:
			return looked{got: differs, named: keys, why: fmt.Sprintf("the block is commit %s of %s, and the project has %s",
				a.Commit, a.Repo, text)}
		case rust && len(siblings) > 0:
			// Other packages of the repository are not the block: two
			// blocks published from one repository share a commit, and
			// one of them installed must not answer for the other.
			return looked{got: absent, why: fmt.Sprintf("Cargo.lock takes %s from commit %s of %s and no package named %s",
				strings.Join(uniq(siblings), ", "), a.Commit, a.Repo, name)}
		case rust && len(p.CargoLocks) > 0:
			return looked{got: absent, why: fmt.Sprintf("%s names no package from commit %s of %s", locks, a.Commit, a.Repo)}
		case rust:
			return looked{why: fmt.Sprintf("it is a Rust library, commit %s of %s, and the project has no Cargo.lock", a.Commit, a.Repo)}
		}
		return looked{why: fmt.Sprintf("it is listed as source code, commit %s of %s, and a copy built in another way than by Cargo from git is not read", a.Commit, a.Repo)}

	case "oci-image":
		// The image is the block by its digest, whatever registry it is
		// pulled from.
		// Another registry's copy of it is named under another repository,
		// and other bytes under that name stand beside it just the same.
		repos := map[string]bool{project.ParseImage(a.Ref).Repo: true}
		for _, img := range p.Images {
			if img.Digest == a.Digest {
				repos[img.Repo] = true
			}
		}
		for _, repo := range p.DigestRepos[a.Digest] {
			repos[repo] = true
		}
		var is, named, others []string
		var beside []project.Image
		for _, img := range p.Images {
			switch {
			case img.Digest == a.Digest:
				is = append(is, imageKey(img))
			case repos[img.Repo]:
				beside = append(beside, img)
				named = append(named, imageKey(img))
				others = append(others, img.Raw+" ("+img.Where+")")
			}
		}
		_, written := p.Digests[a.Digest]
		switch {
		case written || len(is) > 0:
			return looked{got: there, is: is, beside: beside}
		case len(others) > 0:
			return looked{got: differs, named: named, why: fmt.Sprintf("the block is the image %s with digest %s, and the project names %s. A tag can be moved to other bytes, so name the image by that digest",
				a.Ref, a.Digest, strings.Join(uniq(others), ", "))}
		case len(p.ImageFiles) > 0:
			return looked{got: absent, why: fmt.Sprintf("no Dockerfile or YAML file of the project names the image %s or its digest %s", a.Ref, a.Digest)}
		}
		return looked{why: fmt.Sprintf("it is the image %s, and the project has no Dockerfile and no YAML file that names an image", a.Ref)}

	case "archive":
		return looked{why: fmt.Sprintf("it is the file at %s, and nothing the tool reads says whether a project holds a copy of it", a.URL)}
	}
	return looked{why: fmt.Sprintf("it is a %s package, and only Cargo.lock and image references are read so far", a.Type)}
}

// describe says which package a Cargo.lock has, for a message.
func describe(pkg project.Package) string {
	s := pkg.Name + " " + pkg.Version
	repo, commit, isGit := pkg.Git()
	switch {
	case pkg.Source == "":
		return s + ", a copy on disk"
	case isGit:
		return s + " from commit " + commit + " of " + repo
	case pkg.Checksum != "":
		return s + " with checksum sha256:" + pkg.Checksum
	}
	return s + " from " + pkg.Source
}

func uniq(list []string) []string {
	sort.Strings(list)
	var out []string
	for i, s := range list {
		if i == 0 || s != list[i-1] {
			out = append(out, s)
		}
	}
	return out
}
