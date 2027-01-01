package project

import (
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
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
	// optional: behind a feature. conditional: under [target.*]. dev:
	// under [dev-dependencies].
	optional, conditional, dev bool
	// inherited: "workspace = true", so the workspace's table says the rest.
	inherited bool
	// exact is the version of an "=1.2.3" requirement, and rev a git commit.
	exact, rev string
	// git is the repository the entry takes the package from, if any.
	git string
}

// cargoPatch is one entry of a [patch] table: for the package the entry is
// about, taken from source, use what to asks for instead. A [replace]
// entry has no source, and stands for the package wherever it is from.
type cargoPatch struct {
	source string
	to     tomlDep
}

// cargoManifest is what is read of one Cargo.toml.
type cargoManifest struct {
	name string
	deps []tomlDep
	// shared is [workspace.dependencies], by key.
	shared map[string]tomlDep
	// workspace: the file has a [workspace] table, and exclude is the
	// folders that table keeps out of the workspace.
	workspace bool
	exclude   []string
	// patches are the entries of the file's [patch] and [replace] tables,
	// each of which can put another package in place of the one a
	// dependency asks for.
	patches []cargoPatch
}

var exactVersion = regexp.MustCompile(`^=\s*([0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.+-]*)$`)

// depTables are the tables of a Cargo.toml that list dependencies, each
// under both of the spellings Cargo takes.
var depTables = []struct {
	key string
	dev bool
}{
	{"dependencies", false},
	{"build-dependencies", false}, {"build_dependencies", false},
	{"dev-dependencies", true}, {"dev_dependencies", true},
}

// parseCargoToml reads the package's name and the dependencies it asks
// for. The file is read as TOML, so however a dependency is written out
// (one line, dotted keys, a table of its own, a value over several lines)
// it is the same dependency.
func parseCargoToml(raw []byte) (cargoManifest, error) {
	m := cargoManifest{shared: map[string]tomlDep{}}
	var doc map[string]any
	if err := toml.Unmarshal(raw, &doc); err != nil {
		return m, err
	}
	if pkg, ok := doc["package"].(map[string]any); ok {
		m.name, _ = pkg["name"].(string)
	}
	listed := func(in map[string]any, conditional bool) {
		for _, t := range depTables {
			m.deps = append(m.deps, readDeps(in[t.key], conditional, t.dev)...)
		}
	}
	listed(doc, false)
	if targets, ok := doc["target"].(map[string]any); ok {
		for _, name := range sortedKeys(targets) {
			if t, ok := targets[name].(map[string]any); ok {
				listed(t, true)
			}
		}
	}
	if ws, ok := doc["workspace"].(map[string]any); ok {
		m.workspace = true
		for _, d := range readDeps(ws["dependencies"], false, false) {
			m.shared[d.key] = d
		}
		if ex, ok := ws["exclude"].([]any); ok {
			for _, e := range ex {
				if s, ok := e.(string); ok {
					m.exclude = append(m.exclude, path.Clean(s))
				}
			}
		}
	}
	// [patch.SOURCE] holds one entry per package, read as a dependency
	// is, and [replace] one per "name:version".
	if sources, ok := doc["patch"].(map[string]any); ok {
		for _, source := range sortedKeys(sources) {
			for _, d := range readDeps(sources[source], false, false) {
				m.patches = append(m.patches, cargoPatch{source: source, to: d})
			}
		}
	}
	if entries, ok := doc["replace"].(map[string]any); ok {
		for _, name := range sortedKeys(entries) {
			if i := strings.IndexAny(name, ":@"); i > 0 {
				name = name[:i]
			}
			m.patches = append(m.patches, cargoPatch{to: tomlDep{key: name, pkg: name}})
		}
	}
	return m, nil
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// readDeps reads one table of dependencies, by key.
func readDeps(table any, conditional, dev bool) []tomlDep {
	entries, _ := table.(map[string]any)
	var out []tomlDep
	for _, key := range sortedKeys(entries) {
		d := tomlDep{key: key, pkg: key, conditional: conditional, dev: dev}
		version := ""
		switch v := entries[key].(type) {
		case string:
			version = v
		case map[string]any:
			if p, ok := v["package"].(string); ok && p != "" {
				d.pkg = p
			}
			version, _ = v["version"].(string)
			d.rev, _ = v["rev"].(string)
			d.git, _ = v["git"].(string)
			d.optional, _ = v["optional"].(bool)
			d.inherited, _ = v["workspace"].(bool)
		default:
			continue
		}
		if e := exactVersion.FindStringSubmatch(strings.TrimSpace(version)); e != nil {
			d.exact = e[1]
		}
		out = append(out, d)
	}
	return out
}

// patchFor gives what a [patch] table of the file puts in place of the
// package taken from the git repository, if one does. A patch is for one
// source: [patch.crates-io] does not reach a package asked for from git.
func (m *cargoManifest) patchFor(pkg, git string) (tomlDep, bool) {
	same := func(a, b string) bool {
		clean := func(s string) string {
			return strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), "/"), ".git")
		}
		return clean(a) == clean(b)
	}
	for _, p := range m.patches {
		if p.to.pkg == pkg && (p.source == "" || git != "" && same(p.source, git)) {
			return p.to, true
		}
	}
	return tomlDep{}, false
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
				if len(f) > 2 && !sameSource(f[2], c.Source) {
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
		// A package the lockfile's workspace does not count as a member,
		// taken by path from outside it, brings no development
		// dependencies with it.
		member := at == path.Dir(lock) || root.workspace && !root.excludes(at, path.Dir(lock))
		asked := map[string]bool{}
		for _, d := range m.deps {
			if d.inherited {
				if s, ok := shared[d.key]; ok {
					d.pkg, d.exact, d.rev, d.git = s.pkg, s.exact, s.rev, s.git
				}
			}
			asked[d.pkg] = true
			if d.dev && !member {
				continue
			}
			if !locked[d.pkg] {
				if !d.optional && !d.conditional {
					stale = append(stale, fmt.Sprintf("%s asks for %s, and %s does not have it among the dependencies of %s", file, d.pkg, lock, m.name))
				}
				continue
			}
			if len(chosen[d.pkg]) == 0 {
				continue // said above, where the lockfile's entry was read
			}
			// A patch for the repository the package is asked from puts
			// what it asks for in place of the line's own repository and
			// commit. It may ask for no commit at all.
			wantRev, patched := d.rev, false
			if d.rev != "" {
				p, ok := root.patchFor(d.pkg, d.git)
				if !ok {
					p, ok = m.patchFor(d.pkg, d.git)
				}
				if ok {
					wantRev, patched = p.rev, true
				}
			}
			// One package of the lockfile has to be what the line asks
			// for: the version and the commit both, where it gives both.
			var versions, commits, elsewhere []string
			exact, rev, both := d.exact == "", wantRev == "", false
			for _, c := range chosen[d.pkg] {
				versions = append(versions, c.Version)
				// Cargo leaves build metadata, the part from a +, out of
				// the comparison.
				e := d.exact == "" || withoutBuild(c.Version) == withoutBuild(d.exact)
				r := wantRev == ""
				switch _, commit, ok := c.Git(); {
				case ok:
					commits = append(commits, commit)
					r = r || sameRev(wantRev, commit, c.Source)
				case c.Source != "":
					elsewhere = append(elsewhere, describeSource(c))
				}
				exact, rev, both = exact || e, rev || r, both || e && r
			}
			asks := file + " asks for " + d.pkg
			if patched {
				asks = file + " asks, through a [patch] table, for " + d.pkg
			}
			switch {
			case both:
			case !exact:
				stale = append(stale, fmt.Sprintf("%s asks for %s =%s, and %s has %s", file, d.pkg, d.exact, lock, strings.Join(versions, ", ")))
			case rev:
				stale = append(stale, fmt.Sprintf("%s =%s at commit %s, and no one package of %s is both", asks, d.exact, wantRev, lock))
			case len(commits) > 0:
				stale = append(stale, fmt.Sprintf("%s at commit %s, and %s has commit %s", asks, wantRev, lock, strings.Join(commits, ", ")))
			case len(elsewhere) > 0:
				// Not from git at all. A copy on disk has no source to
				// compare, so that is not a finding.
				stale = append(stale, fmt.Sprintf("%s from git at commit %s, and %s has %s", asks, wantRev, lock, strings.Join(elsewhere, ", ")))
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

// excludes says whether the workspace whose Cargo.toml this is, in the
// folder root, keeps the folder at out of it.
func (m *cargoManifest) excludes(at, root string) bool {
	rel := strings.TrimPrefix(strings.TrimPrefix(at, root), "/")
	if root == "." {
		rel = at
	}
	for _, e := range m.exclude {
		if ok, _ := path.Match(e, rel); ok || rel == e || strings.HasPrefix(rel, e+"/") {
			return true
		}
	}
	return false
}

// sameSource says whether a dependency line of a lockfile, which names a
// source without the commit, means the package with this source.
func sameSource(edge, source string) bool {
	cut := func(s string) string {
		s = strings.Trim(s, "()")
		if i := strings.IndexByte(s, '#'); i >= 0 {
			s = s[:i]
		}
		return s
	}
	return cut(edge) == cut(source)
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
