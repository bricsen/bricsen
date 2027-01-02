package gate

import (
	"sort"

	"github.com/bricsen/bricsen/internal/doc"
)

// Some warnings say something about a block that stays true for as long as
// the project keeps it: nothing signed shows where it came from, a curator
// described it, the audit it relies on was of other code. verify gives them
// on every run, and a run that always ends in the same eight warnings is
// one where the ninth is not seen. So the lockfile records which of them
// a block had when it was chosen, and verify tells those from the rest.
//
// Nothing is hidden by this: a known warning is printed and counted. And
// only these are ever known. A failure, a hazard not acknowledged, a
// condition not ensured, a claim that weakened and anything about the
// project's own files is new on every run until it is dealt with.

// standing are the warnings a lockfile entry may record as known.
var standing = map[string]bool{
	"origin-not-shown":     true,
	"described-by-curator": true,
	"audit-of-other-code":  true,
}

// StandingWarnings returns the codes of the standing warnings that the gate
// gives about one block as the lockfile would hold it, sorted. Something
// that fails under the project's trust level is not a warning and is not
// among them.
func StandingWarnings(in *Input, b doc.LockedBlock) []string {
	one := *in
	one.Lock = &doc.Lock{PolicyDigest: in.PolicyDigest, Blocks: []doc.LockedBlock{b}}
	subject := b.Name + " " + b.Version
	var codes []string
	for _, f := range Evaluate(&one) {
		if f.Severity == Warn && standing[f.Code] && f.Subject == subject {
			codes = append(codes, f.Code)
		}
	}
	sort.Strings(codes)
	var out []string
	for i, c := range codes {
		if i == 0 || c != codes[i-1] {
			out = append(out, c)
		}
	}
	return out
}

// Known says whether a finding is a warning that the lockfile already
// records: a standing warning that the block's entry names, or one that
// only repeats what the project wrote into the lockfile itself, with its
// reason (a dependency listed as not vetted, a block marked as installed
// elsewhere).
func Known(lock *doc.Lock, f Finding) bool {
	if f.Severity != Warn {
		return false
	}
	switch f.Code {
	case "unvetted", "block-installed-elsewhere":
		return true
	}
	if !standing[f.Code] {
		return false
	}
	for i := range lock.Blocks {
		b := &lock.Blocks[i]
		if b.Name+" "+b.Version == f.Subject && contains(b.KnownWarnings, f.Code) {
			return true
		}
	}
	return false
}
