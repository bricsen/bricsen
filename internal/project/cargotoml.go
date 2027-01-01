package project

import (
	"fmt"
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
	var cur *tomlDep
	flush := func() {
		if cur == nil {
			return
		}
		if cur.pkg == "" {
			cur.pkg = cur.key
		}
		if kind == "workspace" {
			m.shared[cur.key] = *cur
		} else {
			m.deps = append(m.deps, *cur)
		}
		cur = nil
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
			flush()
			section, kind, one = "", "", ""
			continue
		}
		if g := tomlTable.FindStringSubmatch(line); g != nil {
			flush()
			section = strings.TrimSpace(g[1])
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
		switch {
		case section == "package" && key == "name" && dotted == "":
			m.name = strings.Trim(strings.TrimSpace(value), `"'`)
		case kind == "":
		case one != "":
			// [dependencies.serde]: each line is one field of it.
			read(cur, key+dotted+" = "+value)
		default:
			flush()
			cur = &tomlDep{key: key, conditional: conditional}
			switch {
			case dotted != "":
				// serde.workspace = true, serde.version = "1"
				read(cur, strings.TrimPrefix(dotted, ".")+" = "+value)
			case strings.HasPrefix(value, "{"):
				read(cur, value)
			default:
				// serde = "1"
				read(cur, "version = "+value)
			}
			flush()
		}
	}
	flush()
	return m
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
		shared := manifests[path.Dir(lock)].shared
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
		locked := map[string]bool{}
		for _, d := range own.Deps {
			if f := strings.Fields(d); len(f) > 0 {
				locked[f[0]] = true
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
			var versions, commits []string
			exact, rev := d.exact == "", d.rev == ""
			for _, c := range byName[d.pkg] {
				versions = append(versions, c.Version)
				exact = exact || c.Version == d.exact
				if _, commit, ok := c.Git(); ok {
					commits = append(commits, commit)
					rev = rev || strings.HasPrefix(commit, d.rev)
				}
			}
			if !exact {
				stale = append(stale, fmt.Sprintf("%s asks for %s =%s, and %s has %s", file, d.pkg, d.exact, lock, strings.Join(versions, ", ")))
			}
			if !rev && len(commits) > 0 {
				stale = append(stale, fmt.Sprintf("%s asks for %s at commit %s, and %s has commit %s", file, d.pkg, d.rev, lock, strings.Join(commits, ", ")))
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
