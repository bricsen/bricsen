package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/bricsen/bricsen/internal/gate"
	"github.com/bricsen/bricsen/internal/registry"
)

// search and describe are the index for a person at a command line. They
// run the MCP server's own search and describe, so a person and an agent
// are given the same answer, and print it as text, or as the same JSON
// with -json.

// parseWords reads a command's flags and the plain words among them, in any
// order, so that a flag after a word is not silently ignored. It returns
// the words and the exit code to stop with, or -1 to go on.
func parseWords(fs *flag.FlagSet, args []string) ([]string, int) {
	var words []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, 0
			}
			return nil, 2
		}
		if fs.NArg() == 0 {
			return words, -1
		}
		// After "--" everything is a word, as Parse itself has it. Parse
		// drops the "--", so it is found in what Parse took.
		if endedByDashes(fs, args[:len(args)-fs.NArg()]) {
			return append(words, fs.Args()...), -1
		}
		words, args = append(words, fs.Arg(0)), fs.Args()[1:]
	}
}

// endedByDashes says whether Parse stopped at a "--" that ends the flags,
// given the arguments it took. A "--" that is the value of a flag, as in
// "-capability --", does not end them, so the arguments are walked as Parse
// walks them: a flag that is not a switch takes the next one as its value
// unless it is written -name=value.
func endedByDashes(fs *flag.FlagSet, taken []string) bool {
	for i := 0; i < len(taken); i++ {
		if taken[i] == "--" {
			return i == len(taken)-1
		}
		name, _, inline := strings.Cut(strings.TrimLeft(taken[i], "-"), "=")
		f := fs.Lookup(name)
		if f == nil || inline {
			continue
		}
		if b, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && b.IsBoolFlag() {
			continue
		}
		i++
	}
	return false
}

// plain keeps text from an index off a terminal's controls. A manifest is
// written by whoever publishes it, and an escape sequence in a summary could
// otherwise redraw the line that says who described the block. Every control
// character but a newline and a tab is shown as "?".
type plain struct{ w io.Writer }

// drives says whether a character can drive a terminal, reorder the text
// shown on it, or sit in it unseen: the control characters, the line and
// paragraph separators, the marks that turn the direction of text, and
// every character that takes no room where it is shown. The last kind
// matters most to an agent: it reads such characters, a person checking the
// same text does not see them, and the tag characters among them spell
// plain words.
func drives(r rune) bool {
	return r < 0x20 || (r >= 0x7f && r < 0xa0) || r == 0x2028 || r == 0x2029 ||
		unicode.Is(unicode.Cf, r) || (r >= 0xe0000 && r <= 0xe0fff)
}

func (p plain) Write(b []byte) (int, error) {
	clean := strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && drives(r) {
			return '?'
		}
		return r
	}, string(b))
	if _, err := io.WriteString(p.w, clean); err != nil {
		return 0, err
	}
	return len(b), nil
}

// eachLine keeps every message a command prints on one line. A command
// writes one message at a time, and a message quotes text that is not the
// tool's own: a manifest's words, a lockfile's, a file's name. A line break
// in such text would start a line of its own, which could read as a finding
// or a result the tool never gave. So every line break inside a message is
// made a space, and only the one that ends it is kept. It is for commands
// whose messages are each meant as one line.
type eachLine struct{ w io.Writer }

func (e eachLine) Write(b []byte) (int, error) {
	s := string(b)
	body := strings.TrimSuffix(s, "\n")
	out := strings.Map(func(r rune) rune {
		switch r {
		case '\n', '\r', '\v', '\f', 0x85, 0x2028, 0x2029:
			return ' '
		}
		return r
	}, body)
	if len(body) != len(s) {
		out += "\n"
	}
	if _, err := io.WriteString(e.w, out); err != nil {
		return 0, err
	}
	return len(b), nil
}

// jsonPlain does for JSON what plain does for text, and loses nothing: each
// such character is written as its \u escape, which a program reads back as
// the same character. They can only be inside strings, where the escape is
// allowed. The encoder already escapes the ones below a space.
type jsonPlain struct{ w io.Writer }

func (p jsonPlain) Write(b []byte) (int, error) {
	var out strings.Builder
	for _, r := range string(b) {
		if r >= 0x20 && drives(r) {
			fmt.Fprintf(&out, "\\u%04x", r)
			continue
		}
		out.WriteRune(r)
	}
	if _, err := io.WriteString(p.w, out.String()); err != nil {
		return 0, err
	}
	return len(b), nil
}

// looking holds the flags both commands share.
type looking struct {
	s    served
	json *bool
	// named is set when -policy was given, whatever its value.
	named bool
}

// given notes which flags were given. Call it once the flags are parsed.
func (l *looking) given(fs *flag.FlagSet) {
	fs.Visit(func(f *flag.Flag) { l.named = l.named || f.Name == "policy" })
}

func lookFlags(fs *flag.FlagSet) *looking {
	l := &looking{}
	fs.StringVar(&l.s.from.policy, "policy", "bricsen.policy.yaml",
		"the project's policy, which says whose signatures count (default: bricsen.policy.yaml if it is there, otherwise nobody's)")
	fs.StringVar(&l.s.from.index, "index", "", indexUsage+" (default: the public index, oci://"+publicIndex+")")
	fs.StringVar(&l.s.from.signed, "attestations", "",
		"read signed attestations (*.sigstore.json bundles) from this folder and check their signatures")
	fs.StringVar(&l.s.from.root, "trusted-root", "", "a Sigstore trusted root file (default: fetch the public Sigstore root)")
	fs.StringVar(&l.s.from.unsigned, "unsigned-attestations", "",
		"read attestations from plain YAML files in this folder, WITHOUT checking who signed them")
	fs.StringVar(&l.s.today, "today", "", "answer as of this date, as YYYY-MM-DD (default: today, UTC)")
	l.json = fs.Bool("json", false, "print the answer as JSON, as the MCP server gives it to an agent")
	return l
}

// ready fills in what was left out. It returns a function to call when the
// command is done, and what to tell the reader about the answer.
func (l *looking) ready(flags *flag.FlagSet) (done func(), note string, err error) {
	l.given(flags)
	done = func() {}
	if l.s.today != "" {
		if _, err := time.Parse("2006-01-02", l.s.today); err != nil {
			return done, "", errors.New("-today must look like 2027-01-31")
		}
	}
	if l.s.from.index == "" {
		l.s.from.index = registry.Scheme + defaultRegistry
	}
	// Looking through the index is not choosing from it, so it needs no
	// project. Without a policy nobody's signature counts for a level, and
	// who described a block is said all the same.
	// Only a policy that was not asked for may be missing: one that was
	// named and is not there is an error, as for every other command.
	if _, statErr := os.Stat(l.s.from.policy); l.named || statErr == nil || !errors.Is(statErr, fs.ErrNotExist) {
		return done, "", nil
	}
	dir, err := os.MkdirTemp("", "bricsen-look-")
	if err != nil {
		return done, "", err
	}
	done = func() { os.RemoveAll(dir) }
	l.s.from.policy = filepath.Join(dir, "bricsen.policy.yaml")
	if err := os.WriteFile(l.s.from.policy, []byte("schema: bricsen/policy/v0\ntrust: open\n"), 0o600); err != nil {
		return done, "", err
	}
	return done, "No bricsen.policy.yaml here, so nobody's signature is trusted: every level reads asserted. Pass -policy to see what a project's policy makes of these blocks.", nil
}

func printJSON(stdout io.Writer, v any) int {
	enc := json.NewEncoder(jsonPlain{stdout})
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return 2
	}
	return 0
}

// by is who wrote a manifest, in a few words.
func by(d string) string {
	switch d {
	case gate.ByPublisher:
		return "its publisher"
	case gate.ByCurator:
		return "a curator"
	}
	return "not known"
}

// signerName shortens a signer's identity for a table: a workflow on GitHub
// is named by its repository. describe gives the identity whole.
func signerName(identity string) string {
	rest, ok := strings.CutPrefix(identity, "https://github.com/")
	if parts := strings.SplitN(rest, "/", 3); ok && len(parts) == 3 && parts[0] != "" && parts[1] != "" {
		return parts[0] + "/" + parts[1]
	}
	return identity
}

// byWhom is by, with the curators' names.
func byWhom(b found) string {
	if b.DescribedBy != gate.ByCurator {
		return by(b.DescribedBy)
	}
	var names []string
	for _, c := range b.Curators {
		if n := signerName(c); len(names) == 0 || names[len(names)-1] != n {
			names = append(names, n)
		}
	}
	return "curator " + strings.Join(names, ", ")
}

func searchCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bricsen search", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: bricsen search [flags] [WORD...]\n\nList the blocks in the index. Every flag and word narrows the list.")
		fs.PrintDefaults()
	}
	l := lookFlags(fs)
	var a searchArgs
	fs.StringVar(&a.Capability, "capability", "", "a capability term such as serialization.json.parse, or the start of one such as serialization.")
	fs.StringVar(&a.UsedFor, "used-for", "", "where the block fits, such as config or messaging")
	fs.StringVar(&a.Language, "language", "", "a language the block offers, such as rust")
	fs.StringVar(&a.Target, "target", "", "a deployment target: container or microvm")
	fs.StringVar(&a.Kind, "kind", "", "library, container or microvm-image")
	fs.StringVar(&a.DescribedBy, "described-by", "",
		"only blocks whose manifest was written by: publisher (the block's own project), curator (someone else, such as Bricsen) or unknown (nothing signed says)")
	words, code := parseWords(fs, args)
	if code >= 0 {
		return code
	}
	fail := func(v ...any) int {
		fmt.Fprintln(stderr, append([]any{"bricsen search:"}, v...)...)
		return 2
	}
	a.Query = strings.Join(words, " ")
	done, note, err := l.ready(fs)
	defer done()
	if err != nil {
		return fail(err)
	}
	_, out, err := l.s.search(context.Background(), nil, a)
	if err != nil {
		return fail(err)
	}
	if note != "" {
		out.Notes = append(out.Notes, note)
	}
	if *l.json {
		return printJSON(stdout, out)
	}
	stdout = plain{stdout}
	for _, n := range out.Notes {
		fmt.Fprintln(stderr, "note:", clean(n))
	}
	if len(out.Blocks) == 0 {
		fmt.Fprintln(stdout, "No block matches.")
		return 0
	}
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "BLOCK\tVERSION\tKIND\tDESCRIBED BY\tTRUSTED LEVEL\tSUMMARY")
	for _, b := range out.Blocks {
		summary := b.Summary
		if b.Withdrawn != "" {
			summary = "WITHDRAWN. " + summary
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", clean(b.Name), clean(b.Version), clean(b.Kind), clean(byWhom(b)), clean(b.Trusted), clean(summary))
	}
	tw.Flush()
	fmt.Fprintf(stdout, "\n%d block version(s). \"bricsen describe NAME\" shows one in full.\n", len(out.Blocks))
	return 0
}

func describeCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bricsen describe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: bricsen describe [flags] NAME[@VERSION]\n\nShow one block: who wrote its manifest, where its files came from, what each claim is worth, and what a caller must do.")
		fs.PrintDefaults()
	}
	l := lookFlags(fs)
	words, code := parseWords(fs, args)
	if code >= 0 {
		return code
	}
	fail := func(v ...any) int {
		fmt.Fprintln(stderr, append([]any{"bricsen describe:"}, v...)...)
		return 2
	}
	if len(words) != 1 {
		return fail("name one block, as NAME or NAME@VERSION")
	}
	var a describeArgs
	a.Name, a.Version, _ = strings.Cut(words[0], "@")
	done, note, err := l.ready(fs)
	defer done()
	if err != nil {
		return fail(err)
	}
	_, out, err := l.s.describe(context.Background(), nil, a)
	if err != nil {
		return fail(strings.Replace(err.Error(), "Call search", "Run \"bricsen search\"", 1))
	}
	if note != "" {
		out.Notes = append(out.Notes, note)
	}
	if *l.json {
		return printJSON(stdout, out)
	}
	stdout = plain{stdout}
	for _, n := range out.Notes {
		fmt.Fprintln(stderr, "note:", clean(n))
	}
	block, _ := out.Manifest["block"].(map[string]any)
	text := func(key string) string {
		s, _ := block[key].(string)
		return clean(s)
	}
	// Every value printed is one line: a value from the index with a line
	// break in it could otherwise write a line of its own, such as a claim
	// the policy never gave. Line breaks and indents are in the format only.
	p := func(format string, v ...any) {
		for i, e := range v {
			if s, ok := e.(string); ok {
				v[i] = clean(s)
			}
		}
		fmt.Fprintf(stdout, format+"\n", v...)
	}
	p("%s %s (%s, %s)", out.Name, out.Version, text("kind"), text("maturity"))
	p("%s", text("summary"))
	if s := text("solves"); s != "" {
		p("Solves: %s", s)
	}
	p("Capabilities: %s", strings.Join(list2(block["capabilities"]), ", "))
	if out.Withdrawn != "" {
		p("\nWITHDRAWN: %s", out.Withdrawn)
	}

	p("\nDescribed by: %s", by(out.Description.By))
	switch out.Description.By {
	case gate.ByPublisher:
		p("  A build of the block's own repository signed this manifest, so its claims are the publisher's.")
	case gate.ByCurator:
		p("  The block's project has not signed this manifest. Every claim in it is the curator's account.")
	default:
		p("  Nothing signed says who wrote this manifest.")
	}
	for _, c := range out.Description.Curators {
		trusted := "not trusted by this policy"
		if c.Trusted != "" {
			trusted = "trusted by this policy as " + c.Trusted
		}
		until := ""
		if c.Expires != "" {
			until = ", until " + c.Expires
		}
		p("  Curator: %s (%s%s)", c.Identity, trusted, until)
		p("    signed statement %s", c.Attestation)
	}

	if o := out.Origin; o.Shown {
		p("\nOrigin: shown. %s signed the files (signed statement %s).", o.Builder, o.Provenance)
	} else {
		p("\nOrigin: not shown. %s.", strings.TrimSuffix(o.Why, "."))
	}

	p("\nClaims:")
	for _, c := range out.Levels {
		line := fmt.Sprintf("%s: stated %s, counts as %s under this policy", c.Claim, c.Stated, c.Trusted)
		if c.Part {
			line += " (about one part only)"
		}
		if c.TakenBack {
			line += " (taken back by the publisher)"
		}
		if c.Disputed != "" {
			line += " (disputed by " + c.Disputed + ")"
		}
		p("  %s", line)
		if c.AuditGap != "" {
			p("    audit gap: %s", c.AuditGap)
		}
	}
	if len(out.CallerMust) > 0 {
		p("\nA caller must see to:")
		for _, d := range out.CallerMust {
			p("  %s %s: %s", d.Kind, d.ID, clean(d.Text))
			if d.CallerMust != "" {
				p("    The caller must: %s", clean(d.CallerMust))
			}
		}
	}
	p("\nManifest %s. \"bricsen describe -json\" prints it whole.", out.ManifestDigest)
	return 0
}
