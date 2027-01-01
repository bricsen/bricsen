package project

import (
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
	m := parseCargoToml([]byte(appToml))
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
	want := "serde, rustls =0.23.49, pruvo-json rev c0ffee, tracing optional, shared inherited, tiny_http, tempfile, winapi conditional"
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
	m := parseCargoToml([]byte("[dependencies]\nfoo.package = \"bar\"\nbaz = \"1\"\nfoo.version = \"=1.2.3\"\n\n[dev-dependencies]\nfoo.version = \"2\"\n"))
	if len(m.deps) != 3 || m.deps[0].pkg != "baz" || m.deps[1].key != "foo" || m.deps[1].pkg != "bar" || m.deps[1].exact != "1.2.3" ||
		m.deps[2].pkg != "foo" || m.deps[2].exact != "" {
		t.Errorf("%+v", m.deps)
	}
}

// One dependency written over several dotted lines is one dependency.
func TestDottedKeysOfOneDependency(t *testing.T) {
	m := parseCargoToml([]byte("[dependencies]\nfoo.package = \"bar\"\nfoo.version = \"=1.2.3\"\nfoo.optional = true\nbaz.workspace = true\n"))
	if len(m.deps) != 2 || m.deps[0].key != "foo" || m.deps[0].pkg != "bar" || m.deps[0].exact != "1.2.3" || !m.deps[0].optional ||
		m.deps[1].pkg != "baz" || !m.deps[1].inherited {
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
	for _, table := range []string{"[patch.crates-io.foo]\nversion = \"1\"\n", "[patch.crates-io]\nmine = { package = \"foo\", path = \"x\" }\n", "[patch.crates-io]\nmine.package = \"foo\"\nmine.version = \"1\"\n", "[replace]\n\"foo:1.0.0\" = { path = \"x\" }\n"} {
		if got := staleOf(t, dep+"\n"+table, lockOf("foo 1.0.0")); len(got) != 0 {
			t.Errorf("%s: %q", table, got)
		}
	}
	// A table that names another package answers for nothing here.
	if got := staleOf(t, dep+"\n[patch.crates-io]\nother = { path = \"x\" }\n", lockOf("foo 1.0.0")); len(got) != 1 {
		t.Errorf("with a patch of another package: %q", got)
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
