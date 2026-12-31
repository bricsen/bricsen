package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"gopkg.in/yaml.v3"
)

// mcpSession starts the server over an in-memory connection and returns a
// function that calls a tool and decodes its structured answer into out.
// It returns the tool's error text, or "".
func mcpSession(t *testing.T, s *served) func(tool string, args any, out any) string {
	t.Helper()
	ctx := context.Background()
	serverSide, clientSide := mcp.NewInMemoryTransports()
	if _, err := newMCPServer(s).Connect(ctx, serverSide, nil); err != nil {
		t.Fatal(err)
	}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(ctx, clientSide, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	return func(tool string, args any, out any) string {
		t.Helper()
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
		if err != nil {
			return err.Error()
		}
		if res.IsError {
			text := ""
			for _, c := range res.Content {
				if tc, ok := c.(*mcp.TextContent); ok {
					text += tc.Text
				}
			}
			return text
		}
		raw, err := json.Marshal(res.StructuredContent)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatal(err)
		}
		return ""
	}
}

func servedExample(index string) *served {
	return &served{today: "2027-01-15", from: sources{
		policy:   filepath.Join(repoRoot, "examples", "bricsen.policy.yaml"),
		index:    index,
		unsigned: filepath.Join(repoRoot, "examples", "attestations"),
	}}
}

// An agent and a person must get the same block: the tool's lockfile entry
// is the one the command line prints for the same request.
func TestTheMCPServerResolvesAsTheCommandLineDoes(t *testing.T) {
	call := mcpSession(t, servedExample(filepath.Join(repoRoot, "index")))
	var got resolveOut
	args := resolveArgs{Capabilities: []string{"serialization.json.parse"}, Languages: []string{"rust"},
		Acknowledge: []string{"deep-values-overflow-on-drop"}}
	if msg := call("resolve", args, &got); msg != "" {
		t.Fatal(msg)
	}
	code, out, errs := resolveExample("-capability", "serialization.json.parse", "-language", "rust",
		"-acknowledge", "deep-values-overflow-on-drop")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, errs)
	}
	var printed []map[string]any
	if err := yaml.Unmarshal([]byte(out), &printed); err != nil || len(printed) != 1 {
		t.Fatalf("the command line's entry: %v\n%s", err, out)
	}
	// Through JSON, so that both sides hold the same plain types.
	normal := func(v any) any {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		var plain any
		if err := json.Unmarshal(raw, &plain); err != nil {
			t.Fatal(err)
		}
		return plain
	}
	if !reflect.DeepEqual(normal(got.Entry), normal(printed[0])) {
		t.Errorf("the tool's entry differs from the command line's:\n%v\n%v", got.Entry, printed[0])
	}
	if got.Chosen != "pruvo-json@0.0.0+git.b240538" || got.Open != 0 || len(got.Ranked) != 1 {
		t.Errorf("chosen %q, %d not accepted, ranked %v", got.Chosen, got.Open, got.Ranked)
	}
	// The same account the command line gives, the warning about unsigned
	// attestations included.
	for _, line := range got.Notes {
		if !strings.Contains(errs, line) {
			t.Errorf("a note the command line does not print: %q", line)
		}
	}
	if !strings.Contains(strings.Join(got.Notes, "\n"), "read unsigned") {
		t.Errorf("the notes do not say the attestations were unsigned: %v", got.Notes)
	}

	// Nothing qualifies: no block, no entry, and no error either.
	var none resolveOut
	if msg := call("resolve", resolveArgs{Capabilities: []string{"serialization.json.parse"}, Languages: []string{"cobol"}}, &none); msg != "" {
		t.Fatal(msg)
	}
	if none.Chosen != "" || none.Entry != nil {
		t.Errorf("a block was chosen for a request nothing meets: %+v", none)
	}
	for name, bad := range map[string]resolveArgs{
		"no capability":        {},
		"an unknown term":      {Capabilities: []string{"serialization.nope"}},
		"a pick with no why":   {Capabilities: []string{"serialization.json.parse"}, Pick: "pruvo-json@1"},
		"an unknown hazard":    {Capabilities: []string{"serialization.json.parse"}, Acknowledge: []string{"no-such"}},
		"no lockfile to write": {Capabilities: []string{"serialization.json.parse"}, WriteLock: true},
	} {
		var out resolveOut
		if msg := call("resolve", bad, &out); msg == "" {
			t.Errorf("%s was accepted", name)
		}
	}
}

// What an agent reads is what it acts on, so hazards and caller conditions
// arrive whole, with the way through and how strong that way is.
func TestTheMCPServerSaysWhatTheCallerMustDoInFull(t *testing.T) {
	manifest, err := os.ReadFile(filepath.Join(repoRoot, "index", "pruvo-json", "0.0.0+git.b240538", "block.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	// The first claim's own list of conditions.
	const first = "    conditions:\n"
	const limit = "The input is at most 1 MiB, or parsing may take longer than a request allows."
	edited := strings.Replace(string(manifest), first, first+"      - id: input-size\n"+
		"        text: "+limit+"\n        enforced: caller\n        met_by: [checked-entry]\n", 1)
	edited = strings.Replace(edited, "\nclaims:\n", "\nclaims:\n  - id: checked-entry\n    subjects: [\"pruvo_json::parse_checked\"]\n"+
		"    kind: safety\n    statement: parse_checked refuses input over 1 MiB before it calls parse.\n    evidence: tested\n", 1)
	if !strings.Contains(edited, "met_by: [checked-entry]") || !strings.Contains(edited, "id: checked-entry") ||
		strings.Index(string(manifest), first) > strings.Index(string(manifest), "  - id: json-parse-bounded-work\n") {
		t.Fatal("the example manifest no longer has the shape this test edits")
	}
	dir := t.TempDir()
	block := filepath.Join(dir, "index", "pruvo-json", "0.0.0+git.b240538")
	if err := os.MkdirAll(block, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(block, "block.yaml"), []byte(edited), 0o644); err != nil {
		t.Fatal(err)
	}
	s := servedExample(filepath.Join(dir, "index"))
	s.from.unsigned = ""
	s.lock = filepath.Join(dir, "bricsen.lock")
	call := mcpSession(t, s)

	find := func(ds []duty, id string) *duty {
		for i := range ds {
			if ds[i].ID == id {
				return &ds[i]
			}
		}
		t.Fatalf("no duty %q in %+v", id, ds)
		return nil
	}
	request := resolveArgs{Capabilities: []string{"serialization.json.parse"}}
	var got resolveOut
	if msg := call("resolve", request, &got); msg != "" {
		t.Fatal(msg)
	}
	hazard, condition := find(got.CallerMust, "deep-values-overflow-on-drop"), find(got.CallerMust, "input-size")
	if hazard.Kind != "hazard" || hazard.Accepted || !strings.Contains(hazard.Text, "Rust ends the process") ||
		!strings.Contains(hazard.CallerMust, "max_depth") {
		t.Errorf("the hazard is not given in full: %+v", hazard)
	}
	if condition.Kind != "condition" || condition.Accepted || condition.Text != limit ||
		len(condition.Claims) != 1 || condition.Claims[0] != "json-parse-exact" {
		t.Errorf("the condition is not given in full: %+v", condition)
	}
	if len(condition.Ways) != 1 || condition.Ways[0].Subjects != "pruvo_json::parse_checked" || condition.Ways[0].Stated != "tested" || condition.Ways[0].Trusted != "asserted" ||
		!strings.Contains(condition.How, "through: [checked-entry]") || !strings.Contains(condition.How, "ensure: [input-size]") {
		t.Errorf("the way through is not offered with its level: %+v", condition)
	}
	if got.Open != 2 {
		t.Errorf("%d not accepted, want 2", got.Open)
	}
	if _, err := os.Stat(s.lock); err == nil {
		t.Error("the lockfile was written without being asked for")
	}

	// Recorded once the agent says the code handles them, and written.
	request.Acknowledge, request.Through, request.WriteLock = []string{hazard.ID}, []string{"checked-entry"}, true
	if msg := call("resolve", request, &got); msg != "" {
		t.Fatal(msg)
	}
	if got.Open != 0 || !find(got.CallerMust, "input-size").Accepted || !strings.Contains(find(got.CallerMust, "input-size").How, "met through claim checked-entry") {
		t.Errorf("the accepted duties are not marked: %+v", got.CallerMust)
	}
	// No attestation backs either claim here, so the notes say what the
	// way through is worth to this project: nothing a trusted party backs.
	if !strings.Contains(strings.Join(got.Notes, "\n"), "which claim checked-entry backs as asserted") {
		t.Errorf("the notes do not say what the way through is worth: %v", got.Notes)
	}
	if lock, err := os.ReadFile(s.lock); err != nil || !strings.Contains(string(lock), "claim: checked-entry") || got.Lockfile == "" {
		t.Errorf("the lockfile was not written: %v %q\n%s", err, got.Lockfile, lock)
	}

	// describe: the manifest whole, each claim's worth, and every duty.
	var d describeOut
	if msg := call("describe", describeArgs{Name: "pruvo-json"}, &d); msg != "" {
		t.Fatal(msg)
	}
	claims, _ := d.Manifest["claims"].([]any)
	if len(claims) != len(d.Levels) || len(claims) < 2 || d.ManifestDigest == "" {
		t.Errorf("describe: %d claims in the manifest, %d levels, digest %q", len(claims), len(d.Levels), d.ManifestDigest)
	}
	if find(d.CallerMust, "input-size").Text != limit || find(d.CallerMust, "deep-values-overflow-on-drop").CallerMust == "" {
		t.Errorf("describe does not give the duties in full: %+v", d.CallerMust)
	}
	for _, l := range d.Levels {
		// No attestations were offered, so nothing is backed by anyone trusted.
		if l.Trusted != "asserted" {
			t.Errorf("claim %s is %s with no attestation", l.Claim, l.Trusted)
		}
	}
	if msg := call("describe", describeArgs{Name: "no-such-block"}, &d); !strings.Contains(msg, "no block") {
		t.Errorf("an unknown block: %q", msg)
	}

	// search narrows, and an empty search lists everything.
	var all, some, nothing searchOut
	for args, out := range map[searchArgs]*searchOut{
		{}: &all,
		{Query: "JSON parser", Capability: "serialization.", UsedFor: "config", Language: "rust", Target: "microvm", Kind: "library"}: &some,
		{Query: "json", Language: "cobol"}: &nothing,
	} {
		if msg := call("search", args, out); msg != "" {
			t.Fatal(msg)
		}
	}
	if len(all.Blocks) != 1 || len(some.Blocks) != 1 || len(nothing.Blocks) != 0 {
		t.Fatalf("search found %d, %d and %d blocks", len(all.Blocks), len(some.Blocks), len(nothing.Blocks))
	}
	if b := some.Blocks[0]; b.Name != "pruvo-json" || b.Hazards != 1 || b.Trusted != "asserted" || b.Summary == "" {
		t.Errorf("search: %+v", b)
	}
}
