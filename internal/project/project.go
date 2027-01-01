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
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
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
	// file or a kustomization gives a digest on a line of its own.
	Digests map[string]string
	// Unreadable are image references written with a variable, as
	// "where: reference". What they name is known only when the file is used.
	Unreadable []string
	// NotRead are files of package managers that are not read yet, relative
	// to Dir.
	NotRead []string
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

// largest is the size above which a file is not a file a person wrote.
const largest = 8 << 20

// Scan reads the project in dir. Folders whose name starts with a dot are
// not read, nor are node_modules, target and vendor.
func Scan(dir string) (*Project, error) {
	p := &Project{Dir: dir, Digests: map[string]string{}}
	cargoToml := map[string]bool{}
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
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		lower := strings.ToLower(name)
		isYAML := strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml")
		switch {
		case name == "Cargo.toml":
			cargoToml[filepath.ToSlash(filepath.Dir(rel))] = true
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
				if len(f) > 2 && strings.Trim(f[2], "()") != c.Source {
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
	digestIn  = regexp.MustCompile(`sha256:[0-9a-f]{64}`)
	yamlImage = regexp.MustCompile(`^\s*(?:-\s+)?["']?image["']?\s*:\s*["']?([^\s"']+)["']?\s*$`)
	// Bricsen's own files name digests of images they describe, not of
	// images the project uses.
	ownFile = regexp.MustCompile(`(?m)^schema:\s*["']?bricsen/`)
)

func (p *Project) readDockerfile(raw []byte, file string) {
	stages := map[string]bool{}
	for n, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || strings.HasPrefix(f[0], "#") {
			continue
		}
		where := file + ":" + strconv.Itoa(n+1)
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
// whether it named any. It reads lines and not the document, since a Helm
// template is not YAML until it is rendered.
func (p *Project) readYAML(raw []byte, file string) bool {
	if ownFile.Match(raw) {
		return false
	}
	found := false
	for n, line := range strings.Split(string(raw), "\n") {
		line = stripComment(line)
		where := file + ":" + strconv.Itoa(n+1)
		if m := yamlImage.FindStringSubmatch(line); m != nil {
			p.addImage(m[1], where)
			found = true
			continue
		}
		for _, d := range digestIn.FindAllString(line, -1) {
			if _, ok := p.Digests[d]; !ok {
				p.Digests[d] = where
			}
			found = true
		}
	}
	return found
}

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
