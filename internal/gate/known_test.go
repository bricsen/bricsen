package gate

import (
	"testing"

	"github.com/bricsen/bricsen/internal/doc"
)

// Only a warning can be known, and only one of the kinds that stay while
// the block does, for the block whose entry names it.
func TestWhatCountsAsAKnownWarning(t *testing.T) {
	lock := &doc.Lock{Blocks: []doc.LockedBlock{
		{Name: "a", Version: "1", KnownWarnings: []string{"origin-not-shown", "hazard-not-acknowledged"}},
		{Name: "b", Version: "1"},
	}}
	for _, c := range []struct {
		f    Finding
		want bool
	}{
		{Finding{Warn, "origin-not-shown", "a 1", ""}, true},
		{Finding{Fail, "origin-not-shown", "a 1", ""}, false},
		{Finding{Warn, "origin-not-shown", "b 1", ""}, false},
		{Finding{Warn, "origin-not-shown", "a 2", ""}, false},
		{Finding{Warn, "audit-of-other-code", "a 1", ""}, false},
		// Written into an entry by hand, it still is not one that can be known.
		{Finding{Warn, "hazard-not-acknowledged", "a 1", ""}, false},
		{Finding{Warn, "unvetted", "some-crate 1.0", ""}, true},
		{Finding{Fail, "unvetted", "some-crate 1.0", ""}, false},
		{Finding{Warn, "block-installed-elsewhere", "b 1", ""}, true},
		{Finding{Warn, "dependency-unlisted", "some-crate 1.0", ""}, false},
	} {
		if got := Known(lock, c.f); got != c.want {
			t.Errorf("%v: %v", c.f, got)
		}
	}
}
