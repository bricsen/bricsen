// Package doc reads Bricsen's YAML documents and checks them against the schemas.
package doc

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"gopkg.in/yaml.v3"

	"github.com/bricsen/bricsen/spec"
)

// Schema names, as the files in spec/ are called.
const (
	ManifestSchema    = "manifest.schema.json"
	AttestationSchema = "attestation.schema.json"
	PolicySchema      = "policy.schema.json"
	LockSchema        = "lock.schema.json"
)

// Artifact is what a project pins. Two artifacts are the same when every field matches.
type Artifact struct {
	Type    string `json:"type"`
	Repo    string `json:"repo,omitempty"`
	Commit  string `json:"commit,omitempty"`
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
	Ref     string `json:"ref,omitempty"`
	URL     string `json:"url,omitempty"`
	Digest  string `json:"digest,omitempty"`
}

// Pin is what makes two artifacts the same bytes. A git artifact is pinned
// by its commit and every other type by its digest, whatever else it names:
// an image may say which commit it was built from, and is still not that
// commit. An artifact with no type, as the subject of a signed statement is,
// is pinned by whichever it has, the commit first. Pin is empty for an
// artifact that has neither.
func (a Artifact) Pin() string {
	commit := ""
	if a.Commit != "" {
		commit = "gitCommit:" + a.Commit
	}
	switch {
	case a.Type == "git":
		return commit
	case a.Type == "" && commit != "":
		return commit
	}
	return a.Digest
}

// Is reports whether a, the subject of an attestation, is the given
// artifact. A subject with no type may carry a commit and a digest at once,
// and is the artifact when either is the artifact's pin.
func (a Artifact) Is(artifact Artifact) bool {
	pin := artifact.Pin()
	switch {
	case pin == "":
		return false
	case a.Type != "":
		return a.Pin() == pin
	}
	return pin == a.Digest || (a.Commit != "" && pin == "gitCommit:"+a.Commit)
}

// Manifest is the part of block.yaml the gate reads.
type Manifest struct {
	Block struct {
		Name         string   `json:"name"`
		Version      string   `json:"version"`
		Maturity     string   `json:"maturity"`
		Kind         string   `json:"kind"`
		Capabilities []string `json:"capabilities"`
		Languages    []string `json:"languages"`
		Deployment   struct {
			Targets []string `json:"targets"`
		} `json:"deployment"`
	} `json:"block"`
	Source struct {
		Repo   string `json:"repo"`
		Commit string `json:"commit"`
	} `json:"source"`
	Artifacts   []Artifact   `json:"artifacts"`
	Claims      []Claim      `json:"claims"`
	Limitations []Limitation `json:"limitations"`
}

// Claim is the part of a manifest's claim the gate reads.
type Claim struct {
	ID         string      `json:"id"`
	Subjects   []string    `json:"subjects,omitempty"`
	Evidence   string      `json:"evidence"`
	Conditions []Condition `json:"conditions,omitempty"`
	// Capabilities names the block's capabilities the claim is about. Empty
	// means all of them.
	Capabilities []string `json:"capabilities,omitempty"`
	// Extent is "part" for a claim that holds for one part only of what the
	// block does under those capabilities. Anything else means the whole.
	Extent string `json:"extent,omitempty"`
	Review struct {
		Audits []Audit `json:"audits,omitempty"`
	} `json:"review"`
}

// Audit is one audit a claim rests on, with what it covered.
type Audit struct {
	Report string `json:"report"`
	By     string `json:"by"`
	From   string `json:"from,omitempty"`
	To     string `json:"to,omitempty"`
	Covers struct {
		Version string `json:"version,omitempty"`
		Commit  string `json:"commit,omitempty"`
	} `json:"covers"`
	Scope    string `json:"scope,omitempty"`
	Findings string `json:"findings,omitempty"`
}

// About reports whether the claim is about the capability: it names it, or
// names none and so is about all the block has.
func (c *Claim) About(capability string) bool {
	if len(c.Capabilities) == 0 {
		return true
	}
	for _, x := range c.Capabilities {
		if x == capability {
			return true
		}
	}
	return false
}

// Whole reports whether the claim holds for everything the block does under
// the capabilities it is about, and not for one part only.
func (c *Claim) Whole() bool { return c.Extent != "part" }

// CoversBlock reports whether the audit looked at this very code: it names the
// block's version or the commit the block was built from.
func (a *Audit) CoversBlock(m *Manifest) bool {
	return (a.Covers.Version != "" && a.Covers.Version == m.Block.Version) ||
		(a.Covers.Commit != "" && a.Covers.Commit == m.Source.Commit)
}

// checkClaimCapabilities returns what is wrong with the capabilities a
// manifest's claims say they are about, or "". A claim can only be about a
// capability the block has.
func (m *Manifest) checkClaimCapabilities() string {
	has := map[string]bool{}
	for _, c := range m.Block.Capabilities {
		has[c] = true
	}
	for _, c := range m.Claims {
		for _, x := range c.Capabilities {
			if !has[x] {
				return fmt.Sprintf("claim %q: it says it is about %q, which is not a capability of the block", c.ID, x)
			}
		}
	}
	return ""
}

// Condition is something a claim needs in order to hold. Enforced says who
// sees to it: "always", "run-time" or "caller". MetBy names other claims of
// the manifest whose subjects see to a condition left to the caller, so that
// a project going through one of those subjects need not ensure it itself.
type Condition struct {
	ID       string   `json:"id"`
	Text     string   `json:"text"`
	Enforced string   `json:"enforced"`
	MetBy    []string `json:"met_by,omitempty"`
}

// checkMetBy returns what is wrong with the claims a manifest's conditions
// name in met_by, or "". Each must be another claim, about something a
// caller can go through, and the claims must not lead back to where they
// started: two claims that meet each other's conditions rest on nothing.
func (m *Manifest) checkMetBy() string {
	subjects := map[string]int{}
	for _, c := range m.Claims {
		subjects[c.ID] = len(c.Subjects)
	}
	leads := map[string][]string{}
	for _, c := range m.Claims {
		for _, cond := range c.Conditions {
			for _, other := range cond.MetBy {
				if n, ok := subjects[other]; !ok || other == c.ID || n == 0 {
					return fmt.Sprintf("claim %q: condition %q: met_by must name another claim that has a subject, and %q is not one", c.ID, cond.ID, other)
				}
				leads[c.ID] = append(leads[c.ID], other)
			}
		}
	}
	// 1 is a claim on the path being followed, 2 one that is done.
	seen := map[string]int{}
	var loop func(id string) bool
	loop = func(id string) bool {
		switch seen[id] {
		case 1:
			return true
		case 2:
			return false
		}
		seen[id] = 1
		for _, next := range leads[id] {
			if loop(next) {
				return true
			}
		}
		seen[id] = 2
		return false
	}
	for _, c := range m.Claims {
		if loop(c.ID) {
			return fmt.Sprintf("claim %q: its conditions are met by claims whose own conditions lead back to it through met_by, so none of them rests on anything", c.ID)
		}
	}
	return ""
}

// Limitation is something the block does not do, or does in a way that can
// surprise. Kind "hazard" marks one that can harm a caller who does not know it.
type Limitation struct {
	ID         string `json:"id"`
	Kind       string `json:"kind,omitempty"`
	Text       string `json:"text"`
	CallerMust string `json:"caller_must,omitempty"`
}

// Attestor is one entry of a policy's list of whose attestations count.
type Attestor struct {
	ID       string   `json:"id"`
	Identity string   `json:"identity"`
	Issuer   string   `json:"issuer"`
	Levels   []string `json:"levels"`
}

// Policy is bricsen.policy.yaml.
type Policy struct {
	Trust     string     `json:"trust"`
	Attestors []Attestor `json:"attestors"`
	Require   []struct {
		Capability  string `json:"capability"`
		MinEvidence string `json:"min_evidence"`
		Basis       string `json:"basis"`
	} `json:"require"`
	Prefer     []string `json:"prefer"`
	Exceptions []struct {
		Dependency string `json:"dependency"`
		Reason     string `json:"reason"`
		Expires    string `json:"expires"`
	} `json:"exceptions"`
}

// Relied is one claim a project relies on. CallerEnsures names the claim's
// conditions that nothing checks and that the project says its own code meets.
type Relied struct {
	Claim          string   `json:"claim"`
	EffectiveLevel string   `json:"effective_level"`
	Attestations   []string `json:"attestations"`
	CallerEnsures  []string `json:"caller_ensures,omitempty"`
	MetBy          []Met    `json:"met_by,omitempty"`
}

// Met records that a project meets one of a claim's conditions by going
// through the subjects of another claim, which it relies on for that.
type Met struct {
	Condition string `json:"condition"`
	Claim     string `json:"claim"`
}

// LockedBlock is one pinned block in a lockfile.
type LockedBlock struct {
	Name                    string   `json:"name"`
	Version                 string   `json:"version"`
	Artifact                Artifact `json:"artifact"`
	ManifestDigest          string   `json:"manifest_digest"`
	ReliedOn                []Relied `json:"relied_on"`
	AcknowledgedLimitations []string `json:"acknowledged_limitations"`
	// InstalledElsewhere is set when the project says that something
	// outside its own folder installs the block.
	InstalledElsewhere *Elsewhere `json:"installed_elsewhere"`
	// KnownWarnings are the codes of the warnings that verify gave about
	// the block when the entry was written, and gives every time.
	KnownWarnings []string   `json:"known_warnings"`
	Selection     *Selection `json:"selection"`
}

// Elsewhere is a project's word that a block it uses is installed by
// something outside the project's folder, and what that is.
type Elsewhere struct {
	Reason string `json:"reason"`
}

// Request is what a project asks the index for: one need, which one block
// must answer in full.
type Request struct {
	Capabilities []string `json:"capabilities"`
	Languages    []string `json:"languages,omitempty"`
	Targets      []string `json:"targets,omitempty"`
	Kind         string   `json:"kind,omitempty"`
}

// Selection records how a locked block was chosen.
type Selection struct {
	Request Request `json:"request"`
	// Rule is the version of the selection rule that made the choice. A
	// record without one was made by rule 1.
	Rule  int    `json:"rule,omitempty"`
	Index string `json:"index"`
	// Accepted identifies the signed files of the snapshot that verified
	// when the choice was made. It is only used to explain a mismatch.
	Accepted string `json:"accepted,omitempty"`
	Source   string `json:"source,omitempty"`
	Date     string `json:"date"`
	Override *struct {
		InsteadOf string `json:"instead_of"`
		Reason    string `json:"reason"`
	} `json:"override,omitempty"`
}

// Lock is bricsen.lock.
type Lock struct {
	PolicyDigest string        `json:"policy_digest"`
	Blocks       []LockedBlock `json:"blocks"`
	Unvetted     []struct {
		Dependency string `json:"dependency"`
		Version    string `json:"version"`
		Reason     string `json:"reason"`
	} `json:"unvetted"`
}

// Provenance is a signed statement by a build that it made some files. It
// says where files came from and nothing about what they do, so it backs no
// claim.
type Provenance struct {
	// Builder is the identity the signing certificate proves: for a build
	// service, the workflow that ran.
	Builder struct {
		Identity string
		Issuer   string
	}
	// Repo and Commit are the source the certificate says the build ran
	// from. They are empty when the certificate does not say.
	Repo, Commit string
	// Files are the digests of everything the one statement covers.
	Files []string
	// Source is the digest of the file the statement was read from.
	Source string
}

// Attestation is an attestation as the gate uses it: who signed, about which
// artifact, and the predicate. Of the subject, only its pin is compared.
type Attestation struct {
	Signer struct {
		Identity string `json:"identity"`
		Issuer   string `json:"issuer"`
		// Repo is the source repository the signing certificate says the
		// job ran from, or empty when it does not say. A workflow can be
		// called from another repository, and its address alone does not
		// show which one ran it.
		Repo string `json:"repo"`
	} `json:"signer"`
	Subject Artifact `json:"subject"`
	// Source is the digest of the file the attestation was read from.
	Source string `json:"-"`
	// News marks a statement that was signed after the index a lockfile
	// pins and read from somewhere newer. See gate.TakesAway.
	News      bool `json:"-"`
	Predicate struct {
		ManifestDigest string `json:"manifest_digest"`
		Role           string `json:"role"`
		Basis          string `json:"basis"`
		Claims         []struct {
			ID      string `json:"id"`
			Verdict string `json:"verdict"`
			Level   string `json:"level"`
		} `json:"claims"`
		// Block is the signer's word on the block version as a whole,
		// when the statement has one.
		Block   *BlockWord `json:"block"`
		Issued  string     `json:"issued"`
		Expires string     `json:"expires"`
	} `json:"predicate"`
}

// BlockWord is a signer's word on a block version as a whole. It names the
// block and version itself: a manifest can be worded anew under the same
// version, and the word is on the version, not on one wording of it.
type BlockWord struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`
	See     string `json:"see"`
}

// IndexedManifest is a manifest with the digest of the file it came from.
type IndexedManifest struct {
	Manifest
	Digest string
	Path   string
}

// Digest returns the sha256 digest of a file's bytes, as the formats write it.
func Digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Unseen says whether a character can drive a display, reorder the text
// shown on it, or sit in it unseen: the control characters, the line and
// paragraph separators, the marks that turn the direction of text, and
// every character that takes no room where it is shown, the tag characters
// among them. A person who reads a file does not see such a character, and
// a program or an agent that reads the same file does.
func Unseen(r rune) bool {
	return r < 0x20 || (r >= 0x7f && r < 0xa0) || r == 0x2028 || r == 0x2029 ||
		unicode.Is(unicode.Cf, r) || (r >= 0xe0000 && r <= 0xe0fff)
}

// unseenIn names the first character of s that a reader would not see, or
// returns "". Line breaks and tabs are seen for what they are.
func unseenIn(s string) string {
	for _, r := range s {
		if r != '\n' && r != '\t' && Unseen(r) {
			return fmt.Sprintf("%U", r)
		}
	}
	return ""
}

// checkSeen refuses a file's bytes that hold a character a reader would not
// see, in a value, a key or a comment. None of Bricsen's files may hold
// one: what a person reviews must be what a program and an agent read.
func checkSeen(raw []byte) error {
	if !utf8.Valid(raw) {
		return fmt.Errorf("the file is not UTF-8")
	}
	// A byte order mark at the very start is what some editors write, and
	// says nothing to any reader.
	raw = bytes.TrimPrefix(raw, []byte("\ufeff"))
	for i, line := range strings.Split(string(raw), "\n") {
		if c := unseenIn(strings.TrimSuffix(line, "\r")); c != "" {
			return fmt.Errorf("line %d: the character %s is not seen when the file is read, and no Bricsen file may hold one", i+1, c)
		}
	}
	return nil
}

// checkValuesSeen does the same for the values and keys of a document once
// it is read, which also covers a character written as an escape.
func checkValuesSeen(v any) error {
	switch v := v.(type) {
	case string:
		if c := unseenIn(v); c != "" {
			return fmt.Errorf("a value holds the character %s, which is not seen when it is read, and no Bricsen file may hold one", c)
		}
	case []any:
		for _, x := range v {
			if err := checkValuesSeen(x); err != nil {
				return err
			}
		}
	case map[string]any:
		for k, x := range v {
			if c := unseenIn(k); c != "" {
				return fmt.Errorf("a key holds the character %s, which is not seen when it is read, and no Bricsen file may hold one", c)
			}
			if err := checkValuesSeen(x); err != nil {
				return err
			}
		}
	}
	return nil
}

// Parse turns YAML into plain values. Every date stays a string, as the schemas describe it.
func Parse(raw []byte) (any, error) {
	if err := checkSeen(raw); err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var node yaml.Node
	if err := dec.Decode(&node); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("the document is empty")
		}
		return nil, err
	}
	if node.Kind == 0 {
		return nil, fmt.Errorf("the document is empty")
	}
	// A second document would never be checked or used, so it must not be there.
	var more yaml.Node
	if err := dec.Decode(&more); !errors.Is(err, io.EOF) {
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("the file holds more than one YAML document; only one is allowed")
	}
	return plain(&node)
}

func plain(n *yaml.Node) (any, error) {
	switch n.Kind {
	case yaml.DocumentNode:
		return plain(n.Content[0])
	case yaml.AliasNode:
		return plain(n.Alias)
	case yaml.SequenceNode:
		out := make([]any, 0, len(n.Content))
		for _, c := range n.Content {
			v, err := plain(c)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case yaml.MappingNode:
		out := make(map[string]any, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			key := n.Content[i]
			if key.Kind != yaml.ScalarNode {
				return nil, fmt.Errorf("line %d: a key must be plain text", key.Line)
			}
			if _, dup := out[key.Value]; dup {
				return nil, fmt.Errorf("line %d: key %q appears twice", key.Line, key.Value)
			}
			v, err := plain(n.Content[i+1])
			if err != nil {
				return nil, err
			}
			out[key.Value] = v
		}
		return out, nil
	case yaml.ScalarNode:
		switch n.Tag {
		case "!!null":
			return nil, nil
		case "!!bool":
			return strconv.ParseBool(strings.ToLower(n.Value))
		case "!!int":
			i, err := strconv.ParseInt(n.Value, 0, 64)
			if err != nil {
				return nil, fmt.Errorf("line %d: %q is not a whole number this tool reads", n.Line, n.Value)
			}
			return json.Number(strconv.FormatInt(i, 10)), nil
		case "!!float":
			f, err := strconv.ParseFloat(n.Value, 64)
			if err != nil {
				return nil, fmt.Errorf("line %d: %q is not a number this tool reads", n.Line, n.Value)
			}
			return f, nil
		default: // text, and dates, which stay text
			return n.Value, nil
		}
	}
	return nil, fmt.Errorf("line %d: unsupported YAML", n.Line)
}

var compiled = sync.OnceValues(func() (map[string]*jsonschema.Schema, error) {
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	names, err := fs.Glob(spec.FS, "*.schema.json")
	if err != nil {
		return nil, err
	}
	ids := map[string]string{}
	for _, name := range names {
		raw, err := spec.FS.ReadFile(name)
		if err != nil {
			return nil, err
		}
		schema, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		id, _ := schema.(map[string]any)["$id"].(string)
		if id == "" {
			return nil, fmt.Errorf("%s has no $id", name)
		}
		if err := c.AddResource(id, schema); err != nil {
			return nil, err
		}
		ids[name] = id
	}
	out := map[string]*jsonschema.Schema{}
	for name, id := range ids {
		s, err := c.Compile(id)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		out[name] = s
	}
	return out, nil
})

// Validate checks a parsed document against one of the schemas.
func Validate(schema string, v any) error {
	schemas, err := compiled()
	if err != nil {
		return err
	}
	s, ok := schemas[schema]
	if !ok {
		return fmt.Errorf("no schema named %s", schema)
	}
	// The validator wants values as its own JSON reader makes them.
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	if err := s.Validate(inst); err != nil {
		return err
	}
	if err := checkValuesSeen(v); err != nil {
		return err
	}
	if schema == LockSchema {
		return lockReasons(raw)
	}
	return nil
}

// lockReasons refuses a lockfile that marks a block as installed elsewhere
// with a reason of nothing but white space. The schema's pattern cannot say
// so for every kind of space, and the reason is what a reader goes by.
func lockReasons(raw []byte) error {
	var l struct {
		Blocks []struct {
			Name               string     `json:"name"`
			InstalledElsewhere *Elsewhere `json:"installed_elsewhere"`
		} `json:"blocks"`
	}
	if err := json.Unmarshal(raw, &l); err != nil {
		return err
	}
	for _, b := range l.Blocks {
		if e := b.InstalledElsewhere; e != nil && strings.TrimSpace(e.Reason) == "" {
			return fmt.Errorf("block %s: installed_elsewhere needs a reason that says what installs the block, and where", b.Name)
		}
	}
	return nil
}

// load reads a YAML file, checks pick(document) against a schema, and fills out.
func load(path, schema string, pick func(any) any, out any) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	v, err := Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := Validate(schema, pick(v)); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	js, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(js, out); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return raw, nil
}

func whole(v any) any { return v }

// LoadPolicy reads a policy and returns it with the file's digest.
func LoadPolicy(path string) (*Policy, string, error) {
	var p Policy
	raw, err := load(path, PolicySchema, whole, &p)
	if err != nil {
		return nil, "", err
	}
	// The gate keeps each attestor's word by id, so two attestors under one
	// id would overwrite each other, and a confirmation could hide a dispute.
	seen := map[string]bool{}
	for _, a := range p.Attestors {
		if seen[a.ID] {
			return nil, "", fmt.Errorf("%s: attestor id %q is used twice", path, a.ID)
		}
		seen[a.ID] = true
	}
	// Two entries that match the same signer would each give it different
	// levels, and which one counted would depend on their order.
	for i, a := range p.Attestors {
		for _, b := range p.Attestors[:i] {
			if a.Identity == b.Identity && (a.Issuer == b.Issuer || a.Issuer == "" || b.Issuer == "") {
				return nil, "", fmt.Errorf("%s: attestors %q and %q match the same signer; list its levels in one entry", path, b.ID, a.ID)
			}
		}
	}
	return &p, Digest(raw), nil
}

// Files lists the files in dir whose names end in suffix, sorted, as paths.
// dir is taken as written: a folder named "a[1]" is that folder, which a
// glob pattern would not find. A folder that is missing is an error, not an
// empty folder.
func Files(dir, suffix string) ([]string, error) {
	paths, broken, err := FilesAndBroken(dir, suffix)
	if err != nil {
		return nil, err
	}
	if len(broken) > 0 {
		return nil, broken[0].Err
	}
	return paths, nil
}

// Broken is an entry of a folder that could not be looked at, and why.
type Broken struct {
	Path string
	Err  error
}

// FilesAndBroken lists as Files does, and hands back the entries it could
// not look at, such as a link to nothing, in place of stopping at the first.
// Its error is for a folder that cannot be read at all.
func FilesAndBroken(dir, suffix string) ([]string, []Broken, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	var out []string
	var broken []Broken
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), suffix) {
			continue
		}
		path := filepath.Join(dir, e.Name())
		isDir, err := followsToDir(path)
		if err != nil {
			broken = append(broken, Broken{path, err})
			continue
		}
		if !isDir {
			out = append(out, path)
		}
	}
	return out, broken, nil
}

// followsToDir reports whether path is a folder, or a link to one. A listing
// alone does not say what a link points at.
func followsToDir(path string) (bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	return info.IsDir(), nil
}

// subfolders lists the folders in dir, and the links to folders, sorted, as paths.
func subfolders(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		isDir, err := followsToDir(path)
		if err != nil {
			return nil, err
		}
		if isDir {
			out = append(out, path)
		}
	}
	return out, nil
}

// LoadLock reads a lockfile.
func LoadLock(path string) (*Lock, error) {
	var l Lock
	if _, err := load(path, LockSchema, whole, &l); err != nil {
		return nil, err
	}
	return &l, nil
}

// LoadManifest reads one block.yaml, wherever it is kept, and checks it as the
// index does: against the schema, and that its claims refer to each other
// and to the block's capabilities soundly. It returns the file's digest too.
func LoadManifest(path string) (*Manifest, string, error) {
	var m Manifest
	raw, err := load(path, ManifestSchema, whole, &m)
	if err != nil {
		return nil, "", err
	}
	if msg := m.checkMetBy(); msg != "" {
		return nil, "", fmt.Errorf("%s: %s", path, msg)
	}
	if msg := m.checkClaimCapabilities(); msg != "" {
		return nil, "", fmt.Errorf("%s: %s", path, msg)
	}
	return &m, Digest(raw), nil
}

// LoadIndex reads every block.yaml under dir/<name>/<version>/.
func LoadIndex(dir string) ([]IndexedManifest, error) {
	names, err := subfolders(dir)
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, name := range names {
		versions, err := subfolders(name)
		if err != nil {
			return nil, err
		}
		for _, version := range versions {
			path := filepath.Join(version, "block.yaml")
			if _, err := os.Stat(path); err == nil {
				paths = append(paths, path)
			} else if !errors.Is(err, fs.ErrNotExist) {
				return nil, err
			}
		}
	}
	var out []IndexedManifest
	for _, path := range paths {
		loaded, digest, err := LoadManifest(path)
		if err != nil {
			return nil, err
		}
		m := *loaded
		folder := filepath.Dir(path)
		if filepath.Base(folder) != m.Block.Version || filepath.Base(filepath.Dir(folder)) != m.Block.Name {
			return nil, fmt.Errorf("%s: the folder does not match %s/%s", path, m.Block.Name, m.Block.Version)
		}
		out = append(out, IndexedManifest{Manifest: m, Digest: digest, Path: path})
	}
	return out, nil
}

// LoadAttestations reads every .yaml file in dir as an unsigned attestation:
// a signer, a subject and a predicate, in plain YAML. Nothing proves who wrote one.
func LoadAttestations(dir string) ([]Attestation, error) {
	paths, err := Files(dir, ".yaml")
	if err != nil {
		return nil, err
	}
	var out []Attestation
	for _, path := range paths {
		var a Attestation
		pick := func(v any) any {
			m, _ := v.(map[string]any)
			return m["predicate"]
		}
		raw, err := load(path, AttestationSchema, pick, &a)
		if err != nil {
			return nil, err
		}
		a.Source = Digest(raw)
		if a.Signer.Identity == "" {
			return nil, fmt.Errorf("%s: signer.identity is missing", path)
		}
		if a.Subject.Pin() == "" {
			return nil, fmt.Errorf("%s: subject is missing", path)
		}
		out = append(out, a)
	}
	return out, nil
}
