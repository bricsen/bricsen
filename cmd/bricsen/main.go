// Command bricsen checks a project's pinned building blocks against its policy.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/bricsen/bricsen/internal/doc"
	"github.com/bricsen/bricsen/internal/gate"
)

const usage = `bricsen checks a project's pinned building blocks against its policy.

Usage:
  bricsen verify [flags]     check bricsen.lock against bricsen.policy.yaml
  bricsen digest FILE...     print the sha256 digest the formats use for a file

Run "bricsen verify -h" for its flags.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run returns the exit code: 0 passed, 1 the gate failed, 2 it could not run.
func run(args []string, stdout, stderr io.Writer) int {
	out := &checked{w: stdout}
	code := dispatch(args, out, stderr)
	if out.err != nil {
		// A result that could not be written must not look like a result.
		fmt.Fprintln(stderr, "bricsen: could not write the output:", out.err)
		return 2
	}
	return code
}

// checked remembers the first error of the writer it wraps.
type checked struct {
	w   io.Writer
	err error
}

func (c *checked) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	if err != nil && c.err == nil {
		c.err = err
	}
	return n, err
}

// parse reads a command's flags. It returns the exit code to stop with, or -1
// to go on: asking for help is not an error, and a stray argument is, since
// Go would silently ignore every flag after it.
func parse(fs *flag.FlagSet, args []string, stderr io.Writer) int {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "%s: unexpected argument %q; every argument is a flag\n", fs.Name(), fs.Arg(0))
		return 2
	}
	return -1
}

func dispatch(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "verify":
		return verify(args[1:], stdout, stderr)
	case "digest":
		if len(args) < 2 {
			fmt.Fprintln(stderr, "bricsen digest: name at least one file")
			return 2
		}
		for _, path := range args[1:] {
			raw, err := os.ReadFile(path)
			if err != nil {
				fmt.Fprintln(stderr, "bricsen digest:", err)
				return 2
			}
			fmt.Fprintf(stdout, "%s  %s\n", doc.Digest(raw), path)
		}
		return 0
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "bricsen: unknown command %q\n\n%s", args[0], usage)
	return 2
}

func verify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bricsen verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	policyPath := fs.String("policy", "bricsen.policy.yaml", "the project's policy")
	lockPath := fs.String("lock", "bricsen.lock", "the project's lockfile")
	indexDir := fs.String("index", "", "a local copy of the block index (required)")
	unsignedDir := fs.String("unsigned-attestations", "",
		"read attestations from plain YAML files in this folder, WITHOUT checking who signed them")
	today := fs.String("today", "", "the date to check against, as YYYY-MM-DD (default: today, UTC)")
	if code := parse(fs, args, stderr); code >= 0 {
		return code
	}
	if *indexDir == "" {
		fmt.Fprintln(stderr, "bricsen verify: -index is required; this version reads the index from a local folder")
		return 2
	}
	in := gate.Input{Today: *today}
	if in.Today == "" {
		in.Today = time.Now().UTC().Format("2006-01-02")
	} else if _, err := time.Parse("2006-01-02", in.Today); err != nil {
		fmt.Fprintln(stderr, "bricsen verify: -today must look like 2027-01-31")
		return 2
	}
	var err error
	if in.Policy, in.PolicyDigest, err = doc.LoadPolicy(*policyPath); err == nil {
		if in.Lock, err = doc.LoadLock(*lockPath); err == nil {
			if in.Index, err = doc.LoadIndex(*indexDir); err == nil && *unsignedDir != "" {
				in.Attestations, err = doc.LoadAttestations(*unsignedDir)
			}
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "bricsen verify:", err)
		return 2
	}
	if *unsignedDir != "" {
		fmt.Fprintln(stderr, "warning: attestations were read unsigned. Nothing proves who wrote them. Do not rely on this result.")
	} else {
		fmt.Fprintln(stderr, "note: this version cannot fetch or verify signed attestations yet, so every claim counts as asserted.")
	}

	findings := gate.Evaluate(&in)
	for _, f := range findings {
		fmt.Fprintln(stdout, f)
	}
	fails := 0
	for _, f := range findings {
		if f.Severity == gate.Fail {
			fails++
		}
	}
	fmt.Fprintf(stdout, "%d block(s) checked under %s: %d failure(s), %d warning(s)\n",
		len(in.Lock.Blocks), in.Policy.Trust, fails, len(findings)-fails)
	if fails > 0 {
		return 1
	}
	return 0
}
