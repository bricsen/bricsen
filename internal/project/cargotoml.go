package project

import (
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
)

// A Cargo.lock says what the project builds only while it follows the
// Cargo.toml it was made from. Cargo keeps it so on every build, and a
// lockfile edited by hand, or left as it was after Cargo.toml changed, says
// what the project built once. So each Cargo.toml is compared with the
// package of its name in the Cargo.lock at or above it.
//
// Only what can be told without resolving versions is compared: the names
// of the dependencies, a version asked for exactly ("=1.2.3"), and a git
// commit asked for by rev. A dependency that is optional, or that is named
// only for some targets, may rightly be missing from the lockfile, so its
// absence there is not a finding.

// tomlDep is one dependency a Cargo.toml asks for.
type tomlDep struct {
	// key is the name the manifest gives it, and pkg the package it is,
	// which differs when the entry says package = "...".
	key, pkg string
	// optional: behind a feature. conditional: under [target.*].
	optional, conditional bool
	// inherited: "workspace = true", so the workspace's table says the rest.
	inherited bool
	// exact is the version of an "=1.2.3" requirement, and rev a git commit.
	exact, rev string
}

// cargoManifest is what is read of one Cargo.toml.
type cargoManifest struct {
	name string
	deps []tomlDep
	// shared is [workspace.dependencies], by key.
	shared map[string]tomlDep
	// patched: the packages a [patch] or [replace] table of the file
	// names, each of which it can put in place of the one a dependency
	// asks for. "*" stands for all, where the table is written in a way
	// this reader does not take apart.
	patched map[string]bool
}

var (
	tomlTable  = regexp.MustCompile(`^\[([^\[\]]+)\]$`)
	tomlKey    = regexp.MustCompile(`^("[^"]+"|'[^']+'|[A-Za-z0-9_-]+)((?:\.[A-Za-z0-9_-]+)*)\s*=\s*(.*)$`)
	tomlString = func(field string) *regexp.Regexp {
		return regexp.MustCompile(`(?:^|[{,\s])` + field + `\s*=\s*["']([^"']*)["']`)
	}
	tomlPackage = tomlString("package")
	tomlVersion = tomlString("version")
	tomlRev     = tomlString("rev")
	tomlTrue    = func(field string) *regexp.Regexp {
		return regexp.MustCompile(`(?:^|[{,\s])` + field + `\s*=\s*true`)
	}
	tomlOptional  = tomlTrue("optional")
	tomlWorkspace = tomlTrue("workspace")
	exactVersion  = regexp.MustCompile(`^=\s*([0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.+-]*)$`)
)

// depTable says whether a table header is one that lists dependencies, and
// for which: the package's own, some targets' only, or the workspace's. one
// is the dependency a header such as [dependencies.serde] is about.
func depTable(header string) (kind string, conditional bool, one string, ok bool) {
	parts := splitDotted(header)
	if len(parts) >= 2 && parts[0] == "target" {
		conditional = true
		parts = parts[2:]
	}
	if len(parts) >= 2 && parts[0] == "workspace" && parts[1] == "dependencies" && !conditional {
		parts, kind = parts[1:], "workspace"
	}
	if len(parts) == 0 {
		return "", false, "", false
	}
	switch parts[0] {
	case "dependencies", "dev-dependencies", "build-dependencies", "dev_dependencies", "build_dependencies":
	default:
		return "", false, "", false
	}
	if kind == "" {
		kind = "package"
	}
	switch len(parts) {
	case 1:
		return kind, conditional, "", true
	case 2:
		return kind, conditional, parts[1], true
	}
	return "", false, "", false
}

// splitDotted splits a table header at its dots, keeping a quoted part,
// such as 'cfg(unix)', whole.
func splitDotted(s string) []string {
	var out []string
	var cur strings.Builder
	quote := rune(0)
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote = r
		case r == '.':
			out = append(out, strings.TrimSpace(cur.String()))
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	return append(out, strings.TrimSpace(cur.String()))
}

// parseCargoToml reads the package's name and the dependencies it asks
// for. It reads by line, which is how people and Cargo write the file. A
// line it does not understand is passed over, so it can miss a dependency
// and cannot invent one.
func parseCargoToml(raw []byte) cargoManifest {
	m := cargoManifest{shared: map[string]tomlDep{}}
	section, kind, conditional, one := "", "", false, ""
	overrides := 0 // in a patch table: 1 one line per package, 2 one package
	var cur *tomlDep
	// held are the dependencies of this table written as dotted keys,
	// whose lines need not follow one another.
	var held []*tomlDep
	keep := func(d *tomlDep) {
		if d.pkg == "" {
			d.pkg = d.key
		}
		if kind == "workspace" {
			m.shared[d.key] = *d
		} else {
			m.deps = append(m.deps, *d)
		}
	}
	flush := func() {
		if cur != nil {
			keep(cur)
		}
		cur = nil
	}
	endTable := func() {
		flush()
		for _, d := range held {
			keep(d)
		}
		held = nil
	}
	read := func(d *tomlDep, text string) {
		if g := tomlPackage.FindStringSubmatch(text); g != nil {
			d.pkg = g[1]
		}
		if g := tomlVersion.FindStringSubmatch(text); g != nil {
			if e := exactVersion.FindStringSubmatch(strings.TrimSpace(g[1])); e != nil {
				d.exact = e[1]
			}
		}
		if g := tomlRev.FindStringSubmatch(text); g != nil {
			d.rev = g[1]
		}
		d.optional = d.optional || tomlOptional.MatchString(text)
		d.inherited = d.inherited || tomlWorkspace.MatchString(text)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(stripTOMLComment(line))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[[") {
			endTable()
			section, kind, one = "", "", ""
			overrides = 0
			continue
		}
		if g := tomlTable.FindStringSubmatch(line); g != nil {
			endTable()
			section = strings.TrimSpace(g[1])
			overrides = 0
			if parts := splitDotted(section); parts[0] == "patch" || parts[0] == "replace" {
				// [patch.SOURCE] and [replace] hold one line per package;
				// [patch.SOURCE.NAME] and [replace.NAME] are one package.
				at := map[string]int{"patch": 2, "replace": 1}[parts[0]]
				switch {
				case len(parts) == at:
					overrides = 1
				case len(parts) > at:
					overrides = 2
					m.patch(parts[at])
				default:
					m.patch("*")
				}
			}
			var ok bool
			kind, conditional, one, ok = depTable(section)
			if !ok {
				kind, one = "", ""
			}
			if one != "" {
				cur = &tomlDep{key: one, conditional: conditional}
			}
			continue
		}
		g := tomlKey.FindStringSubmatch(line)
		if g == nil {
			continue
		}
		key, dotted, value := strings.Trim(g[1], `"'`), g[2], g[3]
		if overrides > 0 {
			if overrides == 1 {
				m.patch(key)
			}
			// The line may give the package another name than its key.
			field := key + " = " + value
			if dotted != "" {
				// mine.package = "foo"
				field = strings.TrimPrefix(dotted, ".") + " = " + value
			}
			if p := tomlPackage.FindStringSubmatch(field); p != nil {
				m.patch(p[1])
			}
			continue
		}
		switch {
		case section == "package" && key == "name" && dotted == "":
			m.name = strings.Trim(strings.TrimSpace(value), `"'`)
		case kind == "":
		case one != "":
			// [dependencies.serde]: each line is one field of it.
			read(cur, key+dotted+" = "+value)
		case dotted != "":
			// serde.workspace = true, or serde.package = "x" and then
			// serde.version = "1": the lines for one key are one
			// dependency, wherever in the table they stand.
			flush()
			var d *tomlDep
			for _, h := range held {
				if h.key == key {
					d = h
				}
			}
			if d == nil {
				d = &tomlDep{key: key, conditional: conditional}
				held = append(held, d)
			}
			read(d, strings.TrimPrefix(dotted, ".")+" = "+value)
		default:
			flush()
			cur = &tomlDep{key: key, conditional: conditional}
			if strings.HasPrefix(value, "{") {
				read(cur, value)
			} else {
				// serde = "1"
				read(cur, "version = "+value)
			}
			flush()
		}
	}
	endTable()
	return m
}

// patch notes a package that a [patch] or [replace] table names. A
// [replace] key carries the version after a colon or an @.
func (m *cargoManifest) patch(name string) {
	name = strings.Trim(strings.TrimSpace(name), `"'`)
	if i := strings.IndexAny(name, ":@"); i > 0 {
		name = name[:i]
	}
	if m.patched == nil {
		m.patched = map[string]bool{}
	}
	m.patched[name] = true
}

func (m *cargoManifest) patches(name string) bool {
	return m.patched["*"] || m.patched[name]
}

// stripTOMLComment cuts a comment off a line, leaving a # inside a string.
func stripTOMLComment(line string) string {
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
		case c == '#':
			return line[:i]
		}
	}
	return line
}

// compareCargo says where a Cargo.toml and the Cargo.lock at or above it
// disagree. manifests are by folder, relative to the project, and locks are
// the Cargo.lock files read. It returns what it found, and the Cargo.toml
// files whose package the lockfile does not have at all.
func compareCargo(manifests map[string]cargoManifest, locks []string, packages []Package) (stale, unmatched []string) {
	folders := make([]string, 0, len(manifests))
	for at := range manifests {
		folders = append(folders, at)
	}
	sort.Strings(folders)
	for _, at := range folders {
		m := manifests[at]
		file := strings.TrimPrefix(path.Join(at, "Cargo.toml"), "./")
		if m.name == "" {
			// A workspace's own Cargo.toml, with no package.
			continue
		}
		// The nearest Cargo.lock at or above the manifest is the one Cargo uses.
		lock, depth := "", -1
		for _, l := range locks {
			root := path.Dir(l)
			if root == "." || at == root || strings.HasPrefix(at, root+"/") {
				if d := len(root); root != "." && d > depth || depth < 0 {
					lock, depth = l, len(root)
					if root == "." {
						depth = 0
					}
				}
			}
		}
		if lock == "" {
			continue
		}
		root := manifests[path.Dir(lock)]
		shared := root.shared
		var own *Package
		byName := map[string][]Package{}
		for i := range packages {
			pkg := &packages[i]
			if pkg.File != lock {
				continue
			}
			byName[pkg.Name] = append(byName[pkg.Name], *pkg)
			if pkg.Source == "" && pkg.Name == m.name {
				own = pkg
			}
		}
		if own == nil {
			unmatched = append(unmatched, fmt.Sprintf("%s (%s has no package named %s)", file, lock, m.name))
			continue
		}
		// Each dependency of the package is one package of the lockfile.
		// Where several share a name, the lockfile writes the version too,
		// and the source where that still leaves more than one.
		locked := map[string]bool{}
		chosen := map[string][]Package{}
		for _, d := range own.Deps {
			f := strings.Fields(d)
			if len(f) == 0 {
				continue
			}
			locked[f[0]] = true
			found := false
			for _, c := range byName[f[0]] {
				if len(f) > 1 && c.Version != f[1] {
					continue
				}
				if len(f) > 2 && c.Source != strings.Trim(f[2], "()") {
					continue
				}
				chosen[f[0]] = append(chosen[f[0]], c)
				found = true
			}
			if !found {
				// The dependency named is no package of the lockfile, so
				// there is nothing to compare, and Cargo would write the
				// file again.
				stale = append(stale, fmt.Sprintf("%s lists %s among the dependencies of %s and has no such package", lock, strings.Join(f, " "), m.name))
			}
		}
		asked := map[string]bool{}
		for _, d := range m.deps {
			if d.inherited {
				if s, ok := shared[d.key]; ok {
					d.pkg, d.exact, d.rev = s.pkg, s.exact, s.rev
				}
			}
			asked[d.pkg] = true
			if !locked[d.pkg] {
				if !d.optional && !d.conditional {
					stale = append(stale, fmt.Sprintf("%s asks for %s, and %s does not have it among the dependencies of %s", file, d.pkg, lock, m.name))
				}
				continue
			}
			if len(chosen[d.pkg]) == 0 {
				continue // said above, where the lockfile's entry was read
			}
			var versions, commits, elsewhere []string
			exact, rev := d.exact == "", d.rev == ""
			for _, c := range chosen[d.pkg] {
				versions = append(versions, c.Version)
				// Cargo leaves build metadata, the part from a +, out of
				// the comparison.
				exact = exact || withoutBuild(c.Version) == withoutBuild(d.exact)
				switch _, commit, ok := c.Git(); {
				case ok:
					commits = append(commits, commit)
					rev = rev || sameRev(d.rev, commit, c.Source)
				case c.Source != "":
					elsewhere = append(elsewhere, describeSource(c))
				}
			}
			if !exact {
				stale = append(stale, fmt.Sprintf("%s asks for %s =%s, and %s has %s", file, d.pkg, d.exact, lock, strings.Join(versions, ", ")))
			}
			switch {
			case rev:
			case len(commits) > 0:
				stale = append(stale, fmt.Sprintf("%s asks for %s at commit %s, and %s has commit %s", file, d.pkg, d.rev, lock, strings.Join(commits, ", ")))
			case len(elsewhere) > 0 && !root.patches(d.pkg) && !m.patches(d.pkg):
				// Not from git at all. A [patch] table that names the
				// package can rightly put another in its place, and a copy on disk has no
				// source to compare, so neither is a finding.
				stale = append(stale, fmt.Sprintf("%s asks for %s from git at commit %s, and %s has %s", file, d.pkg, d.rev, lock, strings.Join(elsewhere, ", ")))
			}
		}
		var extra []string
		for name := range locked {
			if !asked[name] {
				extra = append(extra, name)
			}
		}
		sort.Strings(extra)
		if len(extra) > 0 {
			stale = append(stale, fmt.Sprintf("%s lists %s among the dependencies of %s, and %s does not ask for %s",
				lock, strings.Join(extra, ", "), m.name, file, map[bool]string{true: "it", false: "them"}[len(extra) == 1]))
		}
	}
	return stale, unmatched
}

// withoutBuild cuts the build metadata off a version.
func withoutBuild(v string) string {
	if i := strings.IndexByte(v, '+'); i >= 0 {
		return v[:i]
	}
	return v
}

var hexRev = regexp.MustCompile(`^[0-9a-fA-F]{4,40}$`)

// sameRev says whether a lockfile package, from git at commit, is what a
// Cargo.toml asking for rev gets. A rev is a commit, in full or cut short,
// or a name such as refs/pull/493/head, which the lockfile keeps in the
// source beside the commit the name stood for.
func sameRev(rev, commit, source string) bool {
	if hexRev.MatchString(rev) && strings.HasPrefix(commit, strings.ToLower(rev)) {
		return true
	}
	// Cargo writes the rev it was given into the source. Where that is
	// the rev Cargo.toml has now, the lockfile follows Cargo.toml, also
	// when the rev is a tag whose name reads as a commit cut short. What
	// is asked here is whether the two files are in step; that a block
	// is at its own commit is checked against the commit itself.
	query := source
	if i := strings.IndexByte(query, '?'); i >= 0 {
		query = query[i+1:]
	} else {
		return false
	}
	if i := strings.IndexByte(query, '#'); i >= 0 {
		query = query[:i]
	}
	for _, kv := range strings.Split(query, "&") {
		value, ok := strings.CutPrefix(kv, "rev=")
		if !ok {
			continue
		}
		if plain, err := url.QueryUnescape(value); err == nil {
			value = plain
		}
		if value == rev {
			return true
		}
	}
	return false
}

// describeSource says where a lockfile package that is not from git comes from.
func describeSource(c Package) string {
	if strings.HasPrefix(c.Source, "registry+") {
		return c.Version + " from a registry"
	}
	return c.Version + " from " + c.Source
}
