package project

import (
	"fmt"
	"sort"
	"strings"
	"testing"
)

const appToml = `[package]
name = "app"            # the service
version = "0.1.0"

[dependencies]
serde = { version = "1", features = ["derive"] }
rustls = "=0.23.49"
json = { package = "pruvo-json", git = "https://example.test/pruvo", rev = "c0ffee" }
tracing = { version = "0.1", optional = true }
shared.workspace = true

[dependencies.tiny_http]
version = "0.12"

[dev-dependencies]
tempfile = "3"

[target.'cfg(windows)'.dependencies]
winapi = "0.3"

[features]
default = []
serde = ["dep:serde"]
`

func lockOf(deps ...string) string {
	var b strings.Builder
	b.WriteString("version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n")
	for _, d := range deps {
		b.WriteString(" \"" + strings.Fields(d)[0] + "\",\n")
	}
	b.WriteString("]\n")
	for _, d := range deps {
		f := strings.Fields(d)
		b.WriteString("\n[[package]]\nname = \"" + f[0] + "\"\nversion = \"" + f[1] + "\"\n")
		if len(f) > 2 {
			b.WriteString("source = \"" + f[2] + "\"\n")
		} else {
			b.WriteString("source = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"aa\"\n")
		}
	}
	return b.String()
}

var inStep = []string{"serde 1.0.200", "rustls 0.23.49", "pruvo-json 0.1.1 git+https://example.test/pruvo?rev=c0ffee#c0ffee00", "shared 2.0.0", "tiny_http 0.12.0", "tempfile 3.1.0"}

func TestACargoTomlIsRead(t *testing.T) {
	m := mustToml(t, []byte(appToml))
	var got []string
	for _, d := range m.deps {
		s := d.pkg
		for _, f := range []struct {
			on   bool
			text string
		}{{d.optional, "optional"}, {d.conditional, "conditional"}, {d.inherited, "inherited"}, {d.exact != "", "=" + d.exact}, {d.rev != "", "rev " + d.rev}} {
			if f.on {
				s += " " + f.text
			}
		}
		got = append(got, s)
	}
	// Each table's dependencies come by key.
	want := "pruvo-json rev c0ffee, rustls =0.23.49, serde, shared inherited, tiny_http, tracing optional, tempfile, winapi conditional"
	if m.name != "app" || strings.Join(got, ", ") != want {
		t.Errorf("%s: %s", m.name, strings.Join(got, ", "))
	}
}

// A lockfile that follows its Cargo.toml is not a finding. Dependencies
// that are optional or for some targets only may be missing from it.
func TestACargoLockInStepWithCargoToml(t *testing.T) {
	p := scan(t, map[string]string{"Cargo.toml": appToml, "Cargo.lock": lockOf(inStep...)})
	if len(p.Stale) != 0 || len(p.NotRead) != 0 {
		t.Errorf("%v %v", p.Stale, p.NotRead)
	}
}

func TestACargoLockOutOfStepWithCargoToml(t *testing.T) {
	without := func(name string, more ...string) []string {
		var out []string
		for _, d := range inStep {
			if !strings.HasPrefix(d, name+" ") {
				out = append(out, d)
			}
		}
		return append(out, more...)
	}
	for _, c := range []struct {
		name string
		deps []string
		want string
	}{
		{"a dependency taken out of the lockfile", without("pruvo-json"), "Cargo.toml asks for pruvo-json, and Cargo.lock does not have it"},
		{"a dependency taken out of Cargo.toml", append(without(""), "left-pad 1.0.0"), "Cargo.lock lists left-pad among the dependencies of app, and Cargo.toml does not ask for it"},
		{"another version than the exact one", without("rustls", "rustls 0.23.10"), "Cargo.toml asks for rustls =0.23.49, and Cargo.lock has 0.23.10"},
		{"another commit", without("pruvo-json", "pruvo-json 0.1.1 git+https://example.test/pruvo?rev=bad#bad00000"), "Cargo.toml asks for pruvo-json at commit c0ffee, and Cargo.lock has commit bad00000"},
	} {
		p := scan(t, map[string]string{"Cargo.toml": appToml, "Cargo.lock": lockOf(c.deps...)})
		if len(p.Stale) != 1 || !strings.Contains(p.Stale[0], c.want) {
			t.Errorf("%s: %q", c.name, p.Stale)
		}
	}
}

// A workspace: each member is compared with the lockfile at the root, and
// what a member inherits is read from the root's table.
func TestAWorkspacesMembersAreCompared(t *testing.T) {
	root := "[workspace]\nmembers = [\"app\"]\n\n[workspace.dependencies]\nshared = { version = \"=2.0.0\" }\n"
	member := "[package]\nname = \"app\"\n\n[dependencies]\nshared = { workspace = true }\n"
	p := scan(t, map[string]string{"Cargo.toml": root, "app/Cargo.toml": member, "Cargo.lock": lockOf("shared 2.0.0")})
	if len(p.Stale) != 0 || len(p.NotRead) != 0 {
		t.Errorf("%v %v", p.Stale, p.NotRead)
	}
	p = scan(t, map[string]string{"Cargo.toml": root, "app/Cargo.toml": member, "Cargo.lock": lockOf("shared 2.1.0")})
	if len(p.Stale) != 1 || !strings.Contains(p.Stale[0], "app/Cargo.toml asks for shared =2.0.0, and Cargo.lock has 2.1.0") {
		t.Errorf("%q", p.Stale)
	}
	// A package the lockfile does not have at all was not compared, and that is said.
	p = scan(t, map[string]string{"Cargo.toml": root, "app/Cargo.toml": member, "tool/Cargo.toml": "[package]\nname = \"tool\"\n", "Cargo.lock": lockOf("shared 2.0.0")})
	if len(p.Stale) != 0 || len(p.NotRead) != 1 || !strings.Contains(p.NotRead[0], "tool/Cargo.toml (Cargo.lock has no package named tool)") {
		t.Errorf("%q %q", p.Stale, p.NotRead)
	}
}

// The dotted lines of one dependency may have another between them.
func TestDottedKeysWithAnotherDependencyBetween(t *testing.T) {
	m := mustToml(t, []byte("[dependencies]\nfoo.package = \"bar\"\nbaz = \"1\"\nfoo.version = \"=1.2.3\"\n\n[dev-dependencies]\nfoo.version = \"2\"\n"))
	if len(m.deps) != 3 || m.deps[0].pkg != "baz" || m.deps[1].key != "foo" || m.deps[1].pkg != "bar" || m.deps[1].exact != "1.2.3" ||
		m.deps[2].pkg != "foo" || m.deps[2].exact != "" {
		t.Errorf("%+v", m.deps)
	}
}

// One dependency written over several dotted lines is one dependency.
func TestDottedKeysOfOneDependency(t *testing.T) {
	m := mustToml(t, []byte("[dependencies]\nfoo.package = \"bar\"\nfoo.version = \"=1.2.3\"\nfoo.optional = true\nbaz.workspace = true\n"))
	if len(m.deps) != 2 || m.deps[1].key != "foo" || m.deps[1].pkg != "bar" || m.deps[1].exact != "1.2.3" || !m.deps[1].optional ||
		m.deps[0].pkg != "baz" || !m.deps[0].inherited {
		t.Errorf("%+v", m.deps)
	}
}

func staleOf(t *testing.T, toml, lock string) []string {
	t.Helper()
	return scan(t, map[string]string{"Cargo.toml": "[package]\nname = \"app\"\n\n" + toml, "Cargo.lock": lock}).Stale
}

// What is compared is the package the project's own package depends on,
// not any package of that name the lockfile happens to hold.
func TestTheDependencyItselfIsCompared(t *testing.T) {
	const reg = "registry+https://github.com/rust-lang/crates.io-index"
	lock := "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"foo 1.0.0\",\n \"mid\",\n]\n" +
		"\n[[package]]\nname = \"foo\"\nversion = \"1.0.0\"\nsource = \"" + reg + "\"\n" +
		"\n[[package]]\nname = \"foo\"\nversion = \"1.2.3\"\nsource = \"" + reg + "\"\n" +
		"\n[[package]]\nname = \"mid\"\nversion = \"1.0.0\"\nsource = \"" + reg + "\"\ndependencies = [\n \"foo 1.2.3\",\n]\n"
	got := staleOf(t, "[dependencies]\nfoo = \"=1.2.3\"\nmid = \"1\"\n", lock)
	if len(got) != 1 || !strings.Contains(got[0], "asks for foo =1.2.3, and Cargo.lock has 1.0.0") {
		t.Errorf("%q", got)
	}
}

// Cargo leaves build metadata out when it matches a version.
func TestBuildMetadataIsNotCompared(t *testing.T) {
	if got := staleOf(t, "[dependencies]\nfoo = \"=1.2.3\"\n", lockOf("foo 1.2.3+upstream")); len(got) != 0 {
		t.Errorf("%q", got)
	}
	if got := staleOf(t, "[dependencies]\nfoo = \"=1.2.3\"\n", lockOf("foo 1.2.3-rc.1")); len(got) != 1 {
		t.Errorf("a pre-release is another version: %q", got)
	}
}

// A rev may be a name. The lockfile keeps the name beside the commit.
func TestARevGivenByName(t *testing.T) {
	dep := "[dependencies]\nfoo = { git = \"https://example.test/foo\", rev = \"refs/pull/493/head\" }\n"
	if got := staleOf(t, dep, lockOf("foo 1.0.0 git+https://example.test/foo?rev=refs%2Fpull%2F493%2Fhead#c0ffee00")); len(got) != 0 {
		t.Errorf("%q", got)
	}
	if got := staleOf(t, dep, lockOf("foo 1.0.0 git+https://example.test/foo?rev=refs/pull/493/head#c0ffee00")); len(got) != 0 {
		t.Errorf("%q", got)
	}
	if got := staleOf(t, dep, lockOf("foo 1.0.0 git+https://example.test/foo?rev=refs/pull/1/head#c0ffee00")); len(got) != 1 {
		t.Errorf("another name: %q", got)
	}
}

// Cargo.toml asks for a commit and the lockfile still has the crate from a
// registry: out of date, unless a [patch] table may have put it there.
func TestAGitDependencyTheLockfileTakesFromARegistry(t *testing.T) {
	dep := "[dependencies]\nfoo = { git = \"https://example.test/foo\", rev = \"c0ffee\" }\n"
	got := staleOf(t, dep, lockOf("foo 1.0.0"))
	if len(got) != 1 || !strings.Contains(got[0], "asks for foo from git at commit c0ffee, and Cargo.lock has 1.0.0 from a registry") {
		t.Errorf("%q", got)
	}
	if got := staleOf(t, dep+"\n[patch.\"https://example.test/foo\"]\nfoo = \"1\"\n", lockOf("foo 1.0.0")); len(got) != 0 {
		t.Errorf("with a patch table: %q", got)
	}
	const from = "[patch.\"https://example.test/foo\"]\n"
	for _, table := range []string{"[patch.\"https://example.test/foo\".foo]\nversion = \"1\"\n", from + "mine = { package = \"foo\", path = \"x\" }\n", from + "mine.package = \"foo\"\nmine.version = \"1\"\n", "[replace]\n\"foo:1.0.0\" = { path = \"x\" }\n"} {
		if got := staleOf(t, dep+"\n"+table, lockOf("foo 1.0.0")); len(got) != 0 {
			t.Errorf("%s: %q", table, got)
		}
	}
	// A table that names another package, or the package from another
	// source, answers for nothing here.
	for _, table := range []string{from + "other = { path = \"x\" }\n", "[patch.crates-io]\nfoo = { path = \"x\" }\n"} {
		if got := staleOf(t, dep+"\n"+table, lockOf("foo 1.0.0")); len(got) != 1 {
			t.Errorf("%s: %q", table, got)
		}
	}
}

// A dependency the lockfile names and does not hold is not a comparison
// that passed.
func TestADependencyTheLockfileNamesAndDoesNotHold(t *testing.T) {
	lock := "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"foo 1.2.3\",\n]\n" +
		"\n[[package]]\nname = \"foo\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
	got := staleOf(t, "[dependencies]\nfoo = \"=1.2.3\"\n", lock)
	if len(got) != 1 || !strings.Contains(got[0], "has no such package") {
		t.Errorf("%q", got)
	}
	// One entry that is held does not answer for another of that name.
	lock = "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"foo 1.2.3\",\n \"foo 2.0.0\",\n]\n" +
		"\n[[package]]\nname = \"foo\"\nversion = \"1.2.3\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
	got = staleOf(t, "[dependencies]\nfoo = \"=1.2.3\"\n", lock)
	if len(got) != 1 || !strings.Contains(got[0], "lists foo 2.0.0 among") {
		t.Errorf("%q", got)
	}
}

// A tag may have a name that reads as a commit cut short, such as 2025.
// The lockfile then has the tag's commit and repeats the name, and it is
// in step. A lockfile written for another rev is not.
func TestARevThatIsATagWithAHexName(t *testing.T) {
	dep := "[dependencies]\nfoo = { git = \"https://example.test/foo\", rev = \"2025\" }\n"
	if got := staleOf(t, dep, lockOf("foo 1.0.0 git+https://example.test/foo?rev=2025#deadbeef00000000000000000000000000000000")); len(got) != 0 {
		t.Errorf("%q", got)
	}
	if got := staleOf(t, dep, lockOf("foo 1.0.0 git+https://example.test/foo?rev=2024#deadbeef00000000000000000000000000000000")); len(got) != 1 {
		t.Errorf("%q", got)
	}
}

// A values file that writes repository and digest as two fields names
// that repository for the digest.
func TestTheRepositoryBesideADigestField(t *testing.T) {
	const sum = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	p := scan(t, map[string]string{"values.yaml": "image:\n  registry: mirror.test\n  repository: cilium\n  digest: " + sum + "\n"})
	if len(p.Images) != 1 || p.Images[0].Repo != "mirror.test/cilium" || p.Images[0].Digest != sum {
		t.Errorf("%+v", p.Images)
	}
}

func mustToml(t *testing.T, raw []byte) cargoManifest {
	t.Helper()
	m, err := parseCargoToml(raw)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// A value may run over several lines, with fields after it.
func TestADependencyWrittenOverSeveralLines(t *testing.T) {
	m := mustToml(t, []byte("[dependencies]\nalias = { version = \"1\", features = [\n], package = \"actual\" }\n"))
	if len(m.deps) != 1 || m.deps[0].key != "alias" || m.deps[0].pkg != "actual" {
		t.Errorf("%+v", m.deps)
	}
}

// A Cargo.toml that is not TOML is said to be unread, not passed over.
func TestACargoTomlThatIsNotTOML(t *testing.T) {
	p := scan(t, map[string]string{"Cargo.toml": "[package\nname = \"app\"\n", "Cargo.lock": lockOf()})
	if len(p.NotRead) != 1 || !strings.Contains(p.NotRead[0], "Cargo.toml (not read as TOML") {
		t.Errorf("%q", p.NotRead)
	}
}

// Where two packages share a name and a version, the lockfile's dependency
// line names the source, without the commit the package's own source ends in.
func TestADependencyLineThatNamesItsSource(t *testing.T) {
	const reg = "registry+https://github.com/rust-lang/crates.io-index"
	lock := "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"foo 1.0.0 (git+https://example.test/foo?rev=c0ffee)\",\n \"mid\",\n]\n" +
		"\n[[package]]\nname = \"foo\"\nversion = \"1.0.0\"\nsource = \"" + reg + "\"\n" +
		"\n[[package]]\nname = \"foo\"\nversion = \"1.0.0\"\nsource = \"git+https://example.test/foo?rev=c0ffee#c0ffee0000000000000000000000000000000000\"\n" +
		"\n[[package]]\nname = \"mid\"\nversion = \"1.0.0\"\nsource = \"" + reg + "\"\ndependencies = [\n \"foo 1.0.0 (" + reg + ")\",\n]\n"
	files := map[string]string{"Cargo.toml": "[package]\nname = \"app\"\n\n[dependencies]\nfoo = { git = \"https://example.test/foo\", rev = \"c0ffee\" }\nmid = \"1\"\n", "Cargo.lock": lock}
	p := scan(t, files)
	if len(p.Stale) != 0 {
		t.Errorf("%q", p.Stale)
	}
	var direct []string
	for _, d := range p.Direct() {
		direct = append(direct, d.Name+" "+d.Source)
	}
	if got := strings.Join(direct, "; "); !strings.Contains(got, "foo git+https://example.test/foo") || strings.Contains(got, "foo "+reg) {
		t.Errorf("direct: %s", got)
	}
}

// A package taken by path from outside the workspace brings no development
// dependencies into the lockfile. A member's are there.
func TestDevelopmentDependenciesOfAPackageOutsideTheWorkspace(t *testing.T) {
	lock := "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"lib\",\n]\n\n[[package]]\nname = \"lib\"\nversion = \"0.1.0\"\n"
	lib := "[package]\nname = \"lib\"\n\n[dev-dependencies]\ntest_helper = \"1\"\n"
	app := "[package]\nname = \"app\"\n\n[dependencies]\nlib = { path = \"lib\" }\n"
	if got := scan(t, map[string]string{"Cargo.toml": app, "lib/Cargo.toml": lib, "Cargo.lock": lock}).Stale; len(got) != 0 {
		t.Errorf("no workspace: %q", got)
	}
	if got := scan(t, map[string]string{"Cargo.toml": app + "\n[workspace]\nexclude = [\"lib\"]\n", "lib/Cargo.toml": lib, "Cargo.lock": lock}).Stale; len(got) != 0 {
		t.Errorf("excluded: %q", got)
	}
	if got := scan(t, map[string]string{"Cargo.toml": app + "\n[workspace]\n", "lib/Cargo.toml": lib, "Cargo.lock": lock}).Stale; len(got) != 1 {
		t.Errorf("a member: %q", got)
	}
}

// The version and the commit a line asks for have to be one package's.
func TestAVersionAndACommitOfTwoPackages(t *testing.T) {
	lock := "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"foo 1.0.0\",\n \"foo 2.0.0\",\n]\n" +
		"\n[[package]]\nname = \"foo\"\nversion = \"1.0.0\"\nsource = \"git+https://example.test/foo?rev=deadbeef#deadbeef00000000000000000000000000000000\"\n" +
		"\n[[package]]\nname = \"foo\"\nversion = \"2.0.0\"\nsource = \"git+https://example.test/foo?rev=c0ffee#c0ffee0000000000000000000000000000000000\"\n"
	got := staleOf(t, "[dependencies]\nfoo = { git = \"https://example.test/foo\", version = \"=1.0.0\", rev = \"c0ffee\" }\n", lock)
	if len(got) != 1 || !strings.Contains(got[0], "no one package") {
		t.Errorf("%q", got)
	}
}

// A patch table that names the package may also put another commit there.
func TestAPatchToAnotherCommit(t *testing.T) {
	dep := "[dependencies]\nfoo = { git = \"https://example.test/foo\", rev = \"c0ffee\" }\n"
	lock := lockOf("foo 1.0.0 git+https://example.test/fork?rev=deadbeef#deadbeef00000000000000000000000000000000")
	if got := staleOf(t, dep, lock); len(got) != 1 {
		t.Errorf("%q", got)
	}
	if got := staleOf(t, dep+"\n[patch.\"https://example.test/foo\"]\nfoo = { git = \"https://example.test/fork\", rev = \"deadbeef\" }\n", lock); len(got) != 0 {
		t.Errorf("patched: %q", got)
	}
	// The patch's own commit is then what the lockfile has to follow.
	got := staleOf(t, dep+"\n[patch.\"https://example.test/foo\"]\nfoo = { git = \"https://example.test/fork\", rev = \"beadfeed\" }\n", lock)
	if len(got) != 1 || !strings.Contains(got[0], "through a [patch] table, for foo at commit beadfeed") {
		t.Errorf("a patch moved on: %q", got)
	}
	// The same for a dependency the package takes from its workspace.
	shared := "[dependencies]\nfoo.workspace = true\n\n[workspace.dependencies]\nfoo = { git = \"https://example.test/foo\", rev = \"c0ffee\" }\n"
	if got := staleOf(t, shared+"\n[patch.\"https://example.test/foo\"]\nfoo = { git = \"https://example.test/fork\", rev = \"deadbeef\" }\n", lock); len(got) != 0 {
		t.Errorf("inherited and patched: %q", got)
	}
}

// The repository beside a digest keeps the name it was written with, is
// read through an alias and under a quoted key, and where its registry is
// a template's to fill in, no repository is made up for it.
func TestTheRepositoryBesideADigestAsWritten(t *testing.T) {
	const sum = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	for name, c := range map[string]struct{ text, repo, written string }{
		"short name":           {"image:\n  repository: cilium\n  digest: " + sum + "\n", "docker.io/library/cilium", "cilium"},
		"alias":                {"repo: &repo mirror.test/cilium\nimage:\n  repository: *repo\n  digest: " + sum + "\n", "mirror.test/cilium", "mirror.test/cilium"},
		"empty registry":       {"image:\n  registry: \"\"\n  repository: mirror.test/cilium\n  digest: " + sum + "\n", "mirror.test/cilium", "mirror.test/cilium"},
		"template, quoted key": {"{{- if .Values.on }}\nimage:\n  \"repository\": mirror.test/cilium\n  digest: " + sum + "\n", "mirror.test/cilium", "mirror.test/cilium"},
		"template, short name": {"{{- if .Values.on }}\nimage:\n  repository: cilium\n  digest: " + sum + "\n", "docker.io/library/cilium", "cilium"},
	} {
		p := scan(t, map[string]string{"values.yaml": c.text})
		if len(p.Images) != 1 || p.Images[0].Repo != c.repo || p.Images[0].Name != c.written || p.Images[0].Digest != sum || len(p.Unreadable) != 0 {
			t.Errorf("%s: %+v, unreadable %q", name, p.Images, p.Unreadable)
		}
	}
	p := scan(t, map[string]string{"templates/a.yaml": "image:\n  registry: {{ .Values.registry }}\n  repository: cilium\n  digest: " + sum + "\n"})
	if len(p.Images) != 0 || len(p.Unreadable) != 1 || p.Digests[sum] == "" {
		t.Errorf("a registry to fill in: %+v, unreadable %q", p.Images, p.Unreadable)
	}
}

// One source can have a patch for each version of a package, under keys
// of their own. The lockfile follows the manifest when it has any of them.
func TestPatchesForTwoVersionsOfAPackage(t *testing.T) {
	manifest := "[dependencies]\nfoo = { git = \"https://example.test/foo\", rev = \"c0ffee\" }\n\n" +
		"[patch.\"https://example.test/foo\"]\nfoo-one = { package = \"foo\", git = \"https://example.test/fork\", rev = \"aaaa111\" }\nfoo-two = { package = \"foo\", git = \"https://example.test/fork\", rev = \"bbbb222\" }\n"
	lock := func(commit string) string {
		return lockOf("foo 2.0.0 git+https://example.test/fork?rev=x#" + commit)
	}
	if got := staleOf(t, manifest, lock("bbbb2220000000000000000000000000000000000")); len(got) != 0 {
		t.Errorf("the second patch is the one in use: %q", got)
	}
	if got := staleOf(t, manifest, lock("cccc3330000000000000000000000000000000000")); len(got) != 1 {
		t.Errorf("neither patch: %q", got)
	}
}

// A patch of crates.io to a commit is compared where the lockfile took
// the package from git, and left alone where Cargo did not use the patch.
func TestAPatchOfTheRegistry(t *testing.T) {
	manifest := "[dependencies]\nfoo = \"1\"\n\n[patch.crates-io]\nfoo = { git = \"https://example.test/fork\", rev = \"beadfeed\" }\n"
	git := func(commit string) string {
		return lockOf("foo 1.0.0 git+https://example.test/fork?rev=x#" + commit)
	}
	if got := staleOf(t, manifest, git("beadfeed00000000000000000000000000000000")); len(got) != 0 {
		t.Errorf("the patch's commit: %q", got)
	}
	if got := staleOf(t, manifest, git("deadbeef00000000000000000000000000000000")); len(got) != 1 {
		t.Errorf("another commit: %q", got)
	}
	if got := staleOf(t, manifest, lockOf("foo 1.0.0")); len(got) != 0 {
		t.Errorf("a patch Cargo did not use: %q", got)
	}
}

// Two packages on disk can share a name. The version says which of them a
// Cargo.toml is, and a version the lockfile does not have is out of date.
func TestTwoPackagesOfOneName(t *testing.T) {
	lock := "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"lib 1.0.0\",\n \"lib 2.0.0\",\n]\n" +
		"\n[[package]]\nname = \"lib\"\nversion = \"1.0.0\"\ndependencies = [\n \"a\",\n]\n" +
		"\n[[package]]\nname = \"lib\"\nversion = \"2.0.0\"\ndependencies = [\n \"b\",\n]\n" +
		"\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n" +
		"\n[[package]]\nname = \"b\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
	files := map[string]string{
		"Cargo.toml":     "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\nlib = { path = \"one\" }\nlib2 = { package = \"lib\", path = \"two\" }\n",
		"Cargo.lock":     lock,
		"one/Cargo.toml": "[package]\nname = \"lib\"\nversion = \"1.0.0\"\n\n[dependencies]\na = \"1\"\n",
		"two/Cargo.toml": "[package]\nname = \"lib\"\nversion = \"2.0.0\"\n\n[dependencies]\nb = \"1\"\n",
	}
	if p := scan(t, files); len(p.Stale) != 0 {
		t.Errorf("each is its own package: %q", p.Stale)
	}
	files["two/Cargo.toml"] = strings.Replace(files["two/Cargo.toml"], "2.0.0", "3.0.0", 1)
	if p := scan(t, files); len(p.Stale) != 1 || !strings.Contains(p.Stale[0], "two/Cargo.toml is lib 3.0.0, and Cargo.lock has lib 1.0.0, 2.0.0") {
		t.Errorf("a version the lockfile does not have: %q", p.Stale)
	}
}

// A repository and a tag as two fields are one image by tag, in a file
// read whole and in a template. A tag beside a digest is no second image,
// and a git checkout's repository and tag are no image.
func TestARepositoryAndATagAsTwoFields(t *testing.T) {
	const d = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	for _, template := range []string{"", "{{ if .Values.on }}\n"} {
		p := scan(t, map[string]string{"values.yaml": template +
			"one:\n  repository: mirror.test/cilium\n  tag: old\n" +
			"two:\n  registry: quay.io\n  repository: cilium/cilium\n  tag: \"v1.20.6\"\n  digest: " + d + "\n" +
			"source:\n  repository: https://example.test/charts.git\n  tag: v1\n" +
			"three:\n  repository: mirror.test/other\n  tag: \"{{ .Chart.AppVersion }}\"\n"})
		var got []string
		for _, i := range p.Images {
			got = append(got, i.Raw)
		}
		if want := []string{"mirror.test/cilium:old", "quay.io/cilium/cilium@" + d}; !sameSet(got, want) {
			t.Errorf("template %q: got %q, want %q (unreadable %q)", template, got, want, p.Unreadable)
		}
	}
}

// A repository a mapping takes through a merge key is the one beside its
// digest, and its own field comes before a merged one.
func TestTheRepositoryThroughAMergeKey(t *testing.T) {
	const d = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	p := scan(t, map[string]string{"values.yaml": "defaults: &defaults\n  repository: mirror.test/cilium\n" +
		"image:\n  <<: *defaults\n  digest: " + d + "\n" +
		"other:\n  <<: [*defaults]\n  repository: mirror.test/own\n  digest: " + d + "\n"})
	var got []string
	for _, i := range p.Images {
		got = append(got, i.Raw)
	}
	if want := []string{"mirror.test/cilium@" + d, "mirror.test/own@" + d}; !sameSet(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func sameSet(a, b []string) bool {
	a, b = append([]string(nil), a...), append([]string(nil), b...)
	sort.Strings(a)
	sort.Strings(b)
	return strings.Join(a, "\n") == strings.Join(b, "\n")
}

// Merges deeper than are followed may hold the repository, so the digest's
// repository is said to be unreadable, not taken to be none.
func TestMergeKeysTooDeepToFollow(t *testing.T) {
	const d = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	var b strings.Builder
	b.WriteString("m0: &m0\n  repository: mirror.test/cilium\n")
	for i := 1; i <= 12; i++ {
		fmt.Fprintf(&b, "m%d: &m%d\n  <<: *m%d\n", i, i, i-1)
	}
	b.WriteString("image:\n  <<: *m12\n  digest: " + d + "\n")
	p := scan(t, map[string]string{"values.yaml": b.String()})
	found := false
	for _, u := range p.Unreadable {
		found = found || strings.Contains(u, "the repository beside digest "+d)
	}
	if !found || len(p.Images) != 0 {
		t.Errorf("images %v, unreadable %q, not read %q", p.Images, p.Unreadable, p.NotRead)
	}
}

// Merge keys that stand for more mappings than can be read are counted
// against the file's bound, and the file is said to be unread.
func TestMergeKeysTooWideToFollow(t *testing.T) {
	var b strings.Builder
	b.WriteString("m0: &m0\n  repository: mirror.test/cilium\n")
	for i := 1; i <= 7; i++ {
		fmt.Fprintf(&b, "m%d: &m%d\n  <<: [%s]\n", i, i, strings.TrimSuffix(strings.Repeat(fmt.Sprintf("*m%d, ", i-1), 40), ", "))
	}
	b.WriteString("image:\n  <<: *m7\n  digest: sha256:2222222222222222222222222222222222222222222222222222222222222222\n")
	p := scan(t, map[string]string{"values.yaml": b.String()})
	if len(p.Unreadable) != 1 || !strings.Contains(p.Unreadable[0], "aliases stand for too much") {
		t.Errorf("unreadable %q, images %v", p.Unreadable, p.Images)
	}
}
