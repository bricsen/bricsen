// Package project reads what a project's own files say it depends on: the
// packages in its Cargo.lock files and the images its Dockerfiles and YAML
// files name. The gate compares that with the lockfile, so that a block the
// lockfile lists is one the project really installs.
//
// It reads files only. It runs nothing and fetches nothing.
package project

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Package is one [[package]] of a Cargo.lock.
type Package struct {
	Name, Version string
	// Source is empty for a package that is part of the project or a copy
	// on disk: a workspace member or a path dependency.
	Source string
	// Checksum is the sha256 of the .crate file, in hex. Cargo records it
	// for packages from a registry only.
	Checksum string
	// Deps are the package's dependencies as Cargo writes them: "name",
	// "name version" or "name version (source)".
	Deps []string
	// File is the Cargo.lock the package was read from, relative to the project.
	File string
}

// Git returns the repository and the full commit of a package that comes
// from a git repository, and false for any other.
func (p Package) Git() (repo, commit string, ok bool) {
	rest, found := strings.CutPrefix(p.Source, "git+")
	if !found {
		return "", "", false
	}
	at := strings.LastIndex(rest, "#")
	if at < 0 {
		return "", "", false
	}
	repo, commit = rest[:at], rest[at+1:]
	if q := strings.Index(repo, "?"); q >= 0 {
		repo = repo[:q]
	}
	return repo, commit, true
}

// Image is one place where a project names a container image.
type Image struct {
	// Raw is the reference as written.
	Raw string
	// Name is the repository as written, without tag or digest. Repo is
	// the same with the registry's defaults filled in, so that "nats" and
	// "docker.io/library/nats" compare equal.
	Name, Repo  string
	Tag, Digest string
	// Where is the file and line, such as "deploy/app.yaml:12".
	Where string
}

// Version is what pins the reference: its digest, or else its tag, or else
// "latest", which is what a reference with neither means.
func (i Image) Version() string {
	switch {
	case i.Digest != "":
		return i.Digest
	case i.Tag != "":
		return i.Tag
	}
	return "latest"
}

// Project is what was read of a project.
type Project struct {
	// Dir is the folder that was read.
	Dir string
	// CargoLocks are the Cargo.lock files found, relative to Dir.
	CargoLocks []string
	Packages   []Package
	// ImageFiles are the Dockerfiles found, and the YAML files that name an
	// image or an image digest.
	ImageFiles []string
	Images     []Image
	// Digests are the image digests written in those files, each with one
	// place it was found. It holds more than Images does: a Helm values
	// file or a kustomization gives a digest on a line of its own. A
	// digest counts only where the file shows it to be an image's.
	Digests map[string]string
	// Unreadable are image references written with a variable, as
	// "where: reference". What they name is known only when the file is used.
	Unreadable []string
	// NotRead are files of package managers that are not read yet, relative
	// to Dir.
	NotRead []string
	// Stale says where a Cargo.toml and its Cargo.lock disagree, one
	// sentence each. A lockfile that does not follow its manifest says what
	// the project built once, not what it builds.
	Stale []string

	// within are the alias targets being read, while a YAML file is.
	within map[*yaml.Node]bool
}

// skipped are folders that hold other people's code or build output, not
// the project's own statement of what it depends on.
var skipped = map[string]bool{"node_modules": true, "target": true, "vendor": true}

// other are the files by which other package managers are recognised.
var other = map[string]bool{
	"go.mod": true, "package.json": true, "requirements.txt": true, "pyproject.toml": true,
	"Pipfile": true, "pom.xml": true, "build.gradle": true, "build.gradle.kts": true,
	"Gemfile": true, "CMakeLists.txt": true, "conanfile.txt": true, "vcpkg.json": true,
}

// aliasBound is how many nodes of one YAML file are read, each alias
// counted for all it stands for.
const aliasBound = 1 << 20

// largest is the size above which a file is not a file a person wrote.
const largest = 8 << 20

// Scan reads the project in dir. Folders whose name starts with a dot are
// not read, nor are node_modules, target and vendor.
func Scan(dir string) (*Project, error) {
	p := &Project{Dir: dir, Digests: map[string]string{}}
	cargoToml := map[string]bool{}
	manifests := map[string]cargoManifest{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if path != dir && (strings.HasPrefix(name, ".") || skipped[name]) {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		lower := strings.ToLower(name)
		isYAML := strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml")
		read := name == "Cargo.lock" || name == "Cargo.toml" || isDockerfile(lower) || isYAML || other[name]
		if !d.Type().IsRegular() {
			// A link is not followed: it may lead out of the project. One
			// that stands where a file would be read is said to be unread.
			if read && d.Type()&fs.ModeSymlink != 0 {
				p.NotRead = append(p.NotRead, rel+" (a link, which is not followed)")
			}
			return nil
		}
		switch {
		case name == "Cargo.toml":
			at := filepath.ToSlash(filepath.Dir(rel))
			cargoToml[at] = true
			if info, err := d.Info(); err != nil {
				return err
			} else if info.Size() > largest {
				p.NotRead = append(p.NotRead, fmt.Sprintf("%s (over %d MB)", rel, largest>>20))
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			m, err := parseCargoToml(raw)
			if err != nil {
				// Cargo would not build from it either. What it asks for
				// is then unknown, and is said to be so.
				p.NotRead = append(p.NotRead, fmt.Sprintf("%s (not read as TOML: %s)", rel, strings.Join(strings.Fields(err.Error()), " ")))
				return nil
			}
			manifests[at] = m
			return nil
		case other[name]:
			p.NotRead = append(p.NotRead, rel)
			return nil
		case name != "Cargo.lock" && !isDockerfile(lower) && !isYAML:
			return nil
		}
		if info, err := d.Info(); err != nil {
			return err
		} else if info.Size() > largest {
			p.NotRead = append(p.NotRead, fmt.Sprintf("%s (over %d MB)", rel, largest>>20))
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		switch {
		case name == "Cargo.lock":
			pkgs, err := parseCargoLock(raw, rel)
			if err != nil {
				return err
			}
			p.CargoLocks = append(p.CargoLocks, rel)
			p.Packages = append(p.Packages, pkgs...)
		case isDockerfile(lower):
			p.ImageFiles = append(p.ImageFiles, rel)
			p.readDockerfile(raw, rel)
		default:
			if p.readYAML(raw, rel) {
				p.ImageFiles = append(p.ImageFiles, rel)
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("could not read the project in %s: %w", dir, err)
	}
	// A Cargo.toml with no Cargo.lock at or above it says what the project
	// asks for and not what it gets.
	var bare []string
	for at := range cargoToml {
		locked := false
		for _, l := range p.CargoLocks {
			root := filepath.ToSlash(filepath.Dir(l))
			if root == "." || at == root || strings.HasPrefix(at, root+"/") {
				locked = true
			}
		}
		if !locked {
			bare = append(bare, strings.TrimPrefix(at+"/Cargo.toml", "./")+" (it has no Cargo.lock)")
		}
	}
	p.NotRead = append(p.NotRead, bare...)
	var unmatched []string
	p.Stale, unmatched = compareCargo(manifests, p.CargoLocks, p.Packages)
	p.NotRead = append(p.NotRead, unmatched...)
	sort.Strings(p.NotRead)
	return p, nil
}

func isDockerfile(lower string) bool {
	for _, base := range []string{"dockerfile", "containerfile"} {
		if lower == base || strings.HasPrefix(lower, base+".") || strings.HasSuffix(lower, "."+base) {
			return true
		}
	}
	return false
}

var cargoKey = regexp.MustCompile(`^([a-z-]+) = "(.*)"$`)

// parseCargoLock reads the packages of a Cargo.lock. Cargo writes the file
// itself, one key to a line, so it is read by line.
func parseCargoLock(raw []byte, file string) ([]Package, error) {
	var out []Package
	var cur *Package
	inDeps := false
	done := func() error {
		if cur == nil {
			return nil
		}
		if cur.Name == "" || cur.Version == "" {
			return fmt.Errorf("%s: a package has no name or no version", file)
		}
		out = append(out, *cur)
		cur = nil
		return nil
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64<<10), largest)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case inDeps:
			if line == "]" {
				inDeps = false
			} else if cur != nil {
				cur.Deps = append(cur.Deps, strings.Trim(line, `",`))
			}
		case strings.HasPrefix(line, "["):
			if err := done(); err != nil {
				return nil, err
			}
			if line == "[[package]]" {
				cur = &Package{File: file}
			}
		case cur == nil:
		case line == "dependencies = [":
			inDeps = true
		case strings.HasPrefix(line, "dependencies = ["):
			// Cargo writes one to a line, and a short list may still be on one.
			list := strings.TrimSuffix(strings.TrimPrefix(line, "dependencies = ["), "]")
			for _, d := range strings.Split(list, ",") {
				if d = strings.Trim(strings.TrimSpace(d), `"`); d != "" {
					cur.Deps = append(cur.Deps, d)
				}
			}
		default:
			m := cargoKey.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			switch m[1] {
			case "name":
				cur.Name = m[2]
			case "version":
				cur.Version = m[2]
			case "source":
				cur.Source = m[2]
			case "checksum":
				cur.Checksum = m[2]
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if err := done(); err != nil {
		return nil, err
	}
	return out, nil
}

// Direct returns the packages the project's own packages depend on and that
// come from somewhere else: a registry or a git repository. Cargo.lock does
// not say which are used only by tests or at build time, so those count too.
func (p *Project) Direct() []Package {
	var out []Package
	seen := map[string]bool{}
	byFile := map[string][]Package{}
	for _, pkg := range p.Packages {
		byFile[pkg.File] = append(byFile[pkg.File], pkg)
	}
	for _, pkg := range p.Packages {
		if pkg.Source != "" {
			continue
		}
		for _, dep := range pkg.Deps {
			f := strings.Fields(dep)
			if len(f) == 0 {
				continue
			}
			for _, c := range byFile[pkg.File] {
				if c.Name != f[0] || c.Source == "" {
					continue
				}
				if len(f) > 1 && c.Version != f[1] {
					continue
				}
				if len(f) > 2 && !sameSource(f[2], c.Source) {
					continue
				}
				key := c.Name + " " + c.Version + " " + c.Source
				if !seen[key] {
					seen[key] = true
					out = append(out, c)
				}
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out
}

var (
	digestIn = regexp.MustCompile(`sha256:[0-9a-f]{64}`)
	// Bricsen's own files name digests of images they describe, not of
	// images the project uses.
	ownFile = regexp.MustCompile(`(?m)^schema:\s*["']?bricsen/`)
)

func (p *Project) readDockerfile(raw []byte, file string) {
	stages := map[string]bool{}
	lines := strings.Split(string(raw), "\n")
	for n := 0; n < len(lines); n++ {
		// An instruction goes on over every line that ends in a backslash.
		// It is reported at the line it starts on.
		start, line := n, strings.TrimRight(lines[n], " \t\r")
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for strings.HasSuffix(line, "\\") && n+1 < len(lines) {
			n++
			next := strings.TrimRight(lines[n], " \t\r")
			if strings.HasPrefix(strings.TrimSpace(next), "#") {
				// A comment line inside an instruction is left out of it.
				continue
			}
			line = strings.TrimSuffix(line, "\\") + " " + next
		}
		f := strings.Fields(strings.TrimSuffix(line, "\\"))
		if len(f) < 2 {
			continue
		}
		where := file + ":" + strconv.Itoa(start+1)
		switch strings.ToUpper(f[0]) {
		case "FROM":
			i := 1
			for i < len(f) && strings.HasPrefix(f[i], "--") {
				i++
			}
			if i >= len(f) {
				continue
			}
			ref := f[i]
			if !stages[strings.ToLower(ref)] && ref != "scratch" {
				p.addImage(ref, where)
			}
			// A stage is known to the lines after it.
			if i+2 < len(f) && strings.EqualFold(f[i+1], "AS") {
				stages[strings.ToLower(f[i+2])] = true
			}
		case "COPY", "ADD":
			for _, flag := range f[1:] {
				ref, ok := strings.CutPrefix(flag, "--from=")
				if !ok {
					continue
				}
				if _, err := strconv.Atoi(ref); err == nil || stages[strings.ToLower(ref)] {
					continue
				}
				p.addImage(ref, where)
			}
		}
	}
}

// readYAML reads the images and image digests a YAML file names, and says
// whether it named any. A file that is YAML is read as a document. One that
// is not, as a Helm template is not until it is rendered, is read by line.
func (p *Project) readYAML(raw []byte, file string) bool {
	if ownFile.Match(raw) {
		return false
	}
	before := len(p.Images) + len(p.Digests) + len(p.Unreadable)
	var docs []*yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	for {
		var n yaml.Node
		err := dec.Decode(&n)
		if err == io.EOF {
			break
		}
		if err != nil {
			docs = nil
			p.readYAMLLines(raw, file)
			return len(p.Images)+len(p.Digests)+len(p.Unreadable) > before
		}
		docs = append(docs, &n)
	}
	// An alias is read where it is used, with the key it is used under. A
	// file can nest aliases so that they stand for far more than it holds,
	// so the reading stops at a bound and says so.
	left := aliasBound
	p.within = map[*yaml.Node]bool{}
	for _, d := range docs {
		p.walkYAML(d, "", file, &left)
	}
	p.within = nil
	if left < 0 {
		p.Unreadable = append(p.Unreadable, file+": its aliases stand for too much to read")
	}
	return len(p.Images)+len(p.Digests)+len(p.Unreadable) > before
}

// digestKeys are the keys under which an image's digest is written on its
// own: in a Helm values file beside "repository", in a kustomization under
// "images".
var digestKeys = map[string]bool{"digest": true, "newdigest": true}

// imageSiblings are the keys that show a mapping to be about an image.
var imageSiblings = map[string]bool{"repository": true, "image": true, "registry": true, "newname": true, "newtag": true}

// pinned is a whole value that is an image reference by a digest.
var pinned = regexp.MustCompile(`^[^\s@]+@sha256:[0-9a-f]{64}$`)

// walkYAML reads one node. An image is the text under a key "image". A
// digest counts where the document shows it to be an image's: in a
// reference that ends in it, or under "digest" in a mapping that names an
// image. A digest anywhere else, such as a file's checksum, is not an
// image.
func (p *Project) walkYAML(n *yaml.Node, key, file string, left *int) {
	if *left < 0 {
		return
	}
	*left--
	switch n.Kind {
	case yaml.AliasNode:
		if n.Alias == nil {
			return
		}
		// An alias inside what it stands for never ends. The file is
		// then said to be unread, as one that passes the bound is.
		if p.within[n.Alias] {
			*left = -1
			return
		}
		p.within[n.Alias] = true
		p.walkYAML(n.Alias, key, file, left)
		delete(p.within, n.Alias)
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, c := range n.Content {
			p.walkYAML(c, key, file, left)
		}
	case yaml.MappingNode:
		about := strings.HasPrefix(key, "image")
		for i := 0; i+1 < len(n.Content); i += 2 {
			about = about || imageSiblings[strings.ToLower(n.Content[i].Value)]
		}
		// The repository is the same for every field of the mapping, so
		// it is made out once.
		fields, whole := imageFields(n, 0, left)
		repo, known := repositoryBeside(fields)
		// Merged mappings too deep to follow may hold the repository.
		known = known && whole
		byDigest := false
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := strings.ToLower(n.Content[i].Value), n.Content[i+1]
			if about && digestKeys[k] && v.Kind == yaml.ScalarNode && digestIn.FindString(v.Value) == v.Value {
				p.digest(v.Value, file+":"+strconv.Itoa(v.Line))
				// With the repository written beside it (repository: and
				// digest: as two fields), the two are one image by digest.
				where := file + ":" + strconv.Itoa(v.Line)
				if !known {
					p.Unreadable = append(p.Unreadable, where+": the repository beside digest "+v.Value)
				} else if repo != "" {
					p.addImage(repo+"@"+v.Value, where)
				}
				byDigest = true
				continue
			}
			p.walkYAML(v, k, file, left)
		}
		// A repository and a tag as two fields are one image by tag. A tag
		// beside a digest is no second image: the digest is what is run.
		if tag := fields["tag"]; !byDigest && fields["digest"] == nil && tag != nil && known && isSplitRepository(repo) {
			if tag.Kind == yaml.ScalarNode && splitTag.MatchString(tag.Value) {
				p.addImage(repo+":"+tag.Value, file+":"+strconv.Itoa(tag.Line))
			}
		}
	case yaml.ScalarNode:
		where := file + ":" + strconv.Itoa(n.Line)
		switch {
		case key == "image" && n.Value != "":
			p.addImage(n.Value, where)
		case pinned.MatchString(n.Value):
			p.digest(n.Value[strings.Index(n.Value, "@")+1:], where)
		}
	}
}

// splitRepository and splitTag are a repository and a tag written as two
// fields. Other things have a repository and a tag too, such as a git
// checkout, so a repository that is an address with a scheme is not read
// as an image's.
var (
	splitRepository = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]*$`)
	splitTag        = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
)

func isSplitRepository(repo string) bool {
	return splitRepository.MatchString(repo) && !strings.Contains(repo, "://")
}

// imageFields gives a mapping's registry, repository, tag and digest
// fields, by name. A field the mapping takes from another through a merge
// key ("<<") counts where the mapping does not write its own, and of two
// merged mappings the first one's. Reading a merged mapping is counted
// against the file's bound, as following an alias is. whole is false where
// the merges go deeper than is followed, or in a ring, so that a field may
// be missing.
func imageFields(n *yaml.Node, depth int, left *int) (out map[string]*yaml.Node, whole bool) {
	out = map[string]*yaml.Node{}
	if depth > 0 {
		// Every merged entry looked at is counted, whatever it is.
		if *left--; *left < 0 {
			return out, false
		}
	}
	if n == nil || n.Kind != yaml.MappingNode {
		return out, true
	}
	if depth > 8 {
		return out, false
	}
	if depth > 0 {
		if *left -= len(n.Content) / 2; *left < 0 {
			return out, false
		}
	}
	whole = true
	var merged []*yaml.Node
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := strings.ToLower(n.Content[i].Value), n.Content[i+1]
		if v.Kind == yaml.AliasNode && v.Alias != nil {
			v = v.Alias
		}
		switch k {
		case "<<":
			if v.Kind == yaml.SequenceNode {
				for _, c := range v.Content {
					if c.Kind == yaml.AliasNode && c.Alias != nil {
						c = c.Alias
					}
					merged = append(merged, c)
				}
			} else {
				merged = append(merged, v)
			}
		case "registry", "repository", "tag":
			if out[k] == nil {
				out[k] = v
			}
		case "digest", "newdigest":
			if out["digest"] == nil {
				out["digest"] = v
			}
		}
	}
	for _, m := range merged {
		if *left < 0 {
			return out, false
		}
		from, all := imageFields(m, depth+1, left)
		whole = whole && all
		for _, k := range []string{"registry", "repository", "tag", "digest"} {
			if out[k] == nil && from[k] != nil {
				out[k] = from[k]
			}
		}
	}
	return out, whole
}

// repositoryBeside gives the repository a mapping names in its own
// repository field, as written, with its registry field in front when it
// has one. known is false where either is there and is not plain text,
// so that no repository can be told.
func repositoryBeside(fields map[string]*yaml.Node) (repo string, known bool) {
	var registry, repository string
	known = true
	for _, k := range []string{"registry", "repository"} {
		v := fields[k]
		if v == nil {
			continue
		}
		if v.Kind != yaml.ScalarNode || strings.ContainsAny(v.Value, "${}") {
			known = false
			continue
		}
		if k == "registry" {
			registry = strings.TrimSpace(v.Value)
		} else {
			repository = strings.TrimSpace(v.Value)
		}
	}
	if repository == "" || !known {
		return "", known
	}
	if registry != "" {
		repository = strings.TrimSuffix(registry, "/") + "/" + repository
	}
	return repository, true
}

func (p *Project) digest(d, where string) {
	if _, ok := p.Digests[d]; !ok {
		p.Digests[d] = where
	}
}

var (
	lineImage  = regexp.MustCompile(`^\s*(?:-\s+)?["']?image["']?\s*:\s*(.*?)\s*$`)
	lineDigest = regexp.MustCompile(`^\s*(?:-\s+)?["']?(?:digest|newDigest)["']?\s*:\s*["']?(sha256:[0-9a-f]{64})["']?\s*$`)
	linePinned = regexp.MustCompile(`[^\s@"']+@(sha256:[0-9a-f]{64})`)
	lineKey    = regexp.MustCompile(`^(\s*(?:-\s+)*)["']?([A-Za-z0-9_.-]+)["']?\s*:`)
	anyImage   = regexp.MustCompile(`\bimage["']?\s*:\s*\S`)
)

// keyOf gives the depth of a line's key, the key, and whether the line
// opens a list item: for "  - name: x", four, "name" and true. A line with
// no key has its indentation and no key.
func keyOf(line string) (int, string, bool) {
	if m := lineKey.FindStringSubmatch(line); m != nil {
		return len(m[1]), m[2], strings.Contains(m[1], "-")
	}
	t := strings.TrimLeft(line, " \t")
	return len(line) - len(t), "", t == "-" || strings.HasPrefix(t, "- ")
}

// readYAMLLines reads a file that is not YAML by line. What it cannot make
// out is recorded as unreadable, never dropped.
func (p *Project) readYAMLLines(raw []byte, file string) {
	lines := strings.Split(string(raw), "\n")
	for n := range lines {
		lines[n] = stripComment(lines[n])
	}
	// about says whether the line's own mapping names an image. Without
	// the document, the mappings are made out by indentation in one pass:
	// a line belongs to the mapping open at its depth, a line that opens a
	// list item starts a new one, and a mapping is under the key on the
	// last shallower line above it. A template's own lines are passed over.
	type mapping struct {
		depth          int
		last           string
		sibling, under bool
		// registry and repository are those fields of the mapping, where
		// they are written out plainly.
		registry, repository string
		unknown              bool
		// tag is the mapping's tag field and tagLine where it stands.
		// digest says the mapping has a digest field.
		tag     string
		tagLine int
		digest  bool
	}
	var open []*mapping
	of := make([]*mapping, len(lines))
	for n, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "{{") {
			continue
		}
		if end := strings.TrimRight(line, " \t\r"); end == "---" || end == "..." || strings.HasPrefix(line, "--- ") {
			// Another document begins: nothing above is beside what follows.
			open = nil
			continue
		}
		d, key, item := keyOf(line)
		// A list marker closes whatever is deeper than the marker itself,
		// however far its key stands from it.
		closes := d
		if item {
			closes = len(line) - len(strings.TrimLeft(line, " \t"))
		}
		for len(open) > 0 && open[len(open)-1].depth > closes {
			open = open[:len(open)-1]
		}
		if key == "" {
			// A list marker alone closes the item before it. Any other
			// line ends what the key above it was saying.
			if t != "-" && len(open) > 0 {
				open[len(open)-1].last = ""
			}
			continue
		}
		if len(open) == 0 || open[len(open)-1].depth != d {
			m := &mapping{depth: d}
			if len(open) > 0 {
				m.under = strings.HasPrefix(strings.ToLower(open[len(open)-1].last), "image")
			}
			open = append(open, m)
		}
		m := open[len(open)-1]
		m.last = key
		m.sibling = m.sibling || imageSiblings[strings.ToLower(key)]
		if k := strings.ToLower(key); digestKeys[k] {
			m.digest = true
		}
		if k := strings.ToLower(key); k == "registry" || k == "repository" || k == "tag" {
			// The value stands after the key, its quote if it has one,
			// and the colon.
			v := ""
			if g := lineValue.FindStringSubmatch(line); g != nil {
				v = strings.TrimSpace(g[1])
			}
			if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
				v = v[1 : len(v)-1]
			}
			switch {
			case k == "tag":
				// A tag that is not plain text names no image here.
				m.tag, m.tagLine = v, n+1
			case strings.ContainsAny(v, " \t\"'[]{}$&*|>"):
				// A template or an alias: which repository is not told.
				m.unknown = true
			case k == "registry":
				m.registry = v
			default:
				m.repository = v
			}
		}
		of[n] = m
	}
	// As in a file read whole: a repository and a tag as two fields are
	// one image by tag, unless a digest beside them says what is run.
	seen := map[*mapping]bool{}
	for _, m := range of {
		if m == nil || seen[m] {
			continue
		}
		seen[m] = true
		repo := m.repository
		if m.registry != "" {
			repo = strings.TrimSuffix(m.registry, "/") + "/" + repo
		}
		if !m.digest && !m.unknown && isSplitRepository(repo) && splitTag.MatchString(m.tag) {
			p.addImage(repo+":"+m.tag, file+":"+strconv.Itoa(m.tagLine))
		}
	}
	about := func(n int) bool {
		return of[n] != nil && (of[n].sibling || of[n].under)
	}
	for n, line := range lines {
		where := file + ":" + strconv.Itoa(n+1)
		if m := lineImage.FindStringSubmatch(line); m != nil {
			v := m[1]
			if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
				v = v[1 : len(v)-1]
			}
			switch {
			case v == "":
				// A mapping follows on the next lines.
			case strings.ContainsAny(v, " \t\"'[]{}$&*|>"):
				p.Unreadable = append(p.Unreadable, where+": "+v)
			default:
				p.addImage(v, where)
			}
			continue
		}
		if m := lineDigest.FindStringSubmatch(line); m != nil {
			// A digest of something else, such as a file, is no image's.
			if about(n) {
				p.digest(m[1], where)
				// As in a file read whole: with the repository beside
				// it, the two are one image by digest.
				if repo := of[n].repository; of[n].unknown {
					p.Unreadable = append(p.Unreadable, where+": the repository beside digest "+m[1])
				} else if repo != "" {
					if reg := of[n].registry; reg != "" {
						repo = strings.TrimSuffix(reg, "/") + "/" + repo
					}
					p.addImage(repo+"@"+m[1], where)
				}
			}
			continue
		}
		if m := linePinned.FindStringSubmatch(line); m != nil {
			p.digest(m[1], where)
			continue
		}
		if anyImage.MatchString(line) {
			p.Unreadable = append(p.Unreadable, where+": "+strings.TrimSpace(line))
		}
	}
}

// lineValue takes the value of a "key: value" line, whose key may be quoted
// and may follow a list marker.
var lineValue = regexp.MustCompile(`^\s*(?:-\s+)?(?:"[^"]*"|'[^']*'|[^:\s]+)\s*:\s*(.*)$`)

// stripComment cuts a YAML comment off a line: a "#" at its start or after
// a space, outside quotes.
func stripComment(line string) string {
	quote := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t'):
			return line[:i]
		}
	}
	return line
}

func (p *Project) addImage(ref, where string) {
	if strings.ContainsAny(ref, "${}") {
		p.Unreadable = append(p.Unreadable, where+": "+ref)
		return
	}
	img := ParseImage(ref)
	img.Where = where
	p.Images = append(p.Images, img)
	if img.Digest != "" {
		if _, ok := p.Digests[img.Digest]; !ok {
			p.Digests[img.Digest] = where
		}
	}
}

// ParseImage splits an image reference into its repository, tag and digest.
func ParseImage(ref string) Image {
	img := Image{Raw: ref}
	ref = strings.TrimPrefix(ref, "docker://")
	if at := strings.Index(ref, "@"); at >= 0 {
		img.Digest = ref[at+1:]
		ref = ref[:at]
	}
	// A colon after the last slash starts a tag. One before it is a port.
	if colon := strings.LastIndex(ref, ":"); colon > strings.LastIndex(ref, "/") {
		img.Tag = ref[colon+1:]
		ref = ref[:colon]
	}
	img.Name = ref
	img.Repo = normalRepo(ref)
	return img
}

// normalRepo fills in what Docker assumes: docker.io when no registry is
// named, and library/ for its official images.
func normalRepo(name string) string {
	name = strings.ToLower(name)
	first, rest, more := strings.Cut(name, "/")
	if !more || (!strings.ContainsAny(first, ".:") && first != "localhost") {
		first, rest = "docker.io", name
	}
	if first == "index.docker.io" || first == "registry-1.docker.io" {
		first = "docker.io"
	}
	if first == "docker.io" && !strings.Contains(rest, "/") {
		rest = "library/" + rest
	}
	return first + "/" + rest
}

// SameRepo compares two git repository addresses as a host treats them:
// without regard to case, a trailing slash or ".git".
func SameRepo(a, b string) bool {
	trim := func(s string) string {
		return strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(s, "/"), ".git"))
	}
	return a != "" && trim(a) == trim(b)
}
