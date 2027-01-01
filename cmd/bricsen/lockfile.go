package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"

	"gopkg.in/yaml.v3"

	"github.com/bricsen/bricsen/internal/doc"
)

const lockHeader = "# Written by \"bricsen resolve -lock\", \"bricsen update\" and \"bricsen unvetted\". Change it with those, not by hand:\n" +
	"# \"bricsen verify\" checks every line of it against the index.\n"

// writeLock puts entry into the lockfile at path, making the file if it is
// not there, and returns a line that says what it did.
//
// The entry takes the place of an entry for the same block, whatever its
// version, and of an entry made for the same request: a project uses one
// version of a block, and one block for a need. Every other entry, and the
// list of dependencies that are not blocks, is kept as it is.
//
// A mark that the block is installed elsewhere says where the project gets
// the block, not which version it is, so it is kept when the entry replaced
// is for the same block and the new entry does not set one. here takes it
// off. An entry for another block starts without it.
//
// A lockfile written under another policy is refused. Its other entries
// were chosen and judged under that policy, and writing the new policy's
// digest over them would pass them off as chosen under this one.
func writeLock(path, policyDigest string, entry map[string]any, here bool) (string, error) {
	kept := ""
	var blocks []any
	var unvetted any
	did := "wrote"
	raw, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return "", err
	default:
		did = "updated"
		old, err := doc.Parse(raw)
		if err != nil {
			return "", fmt.Errorf("%s: %w", path, err)
		}
		if err := doc.Validate(doc.LockSchema, old); err != nil {
			return "", fmt.Errorf("%s is not a lockfile this command can add to: %w", path, err)
		}
		lock := old.(map[string]any)
		if was, _ := lock["policy_digest"].(string); was != policyDigest {
			return "", fmt.Errorf("%s was written under another policy (%s, and the policy is now %s). "+
				"Its blocks were chosen under that one. Run \"bricsen update\" first with whichever of -policy, -lock, -index, -attestations, -unsigned-attestations, -trusted-root and -today this command was given, which makes every choice in it again under the policy as it is now, "+
				"or resolve each of them again into a new lockfile", path, was, policyDigest)
		}
		unvetted = lock["unvetted"]
		for _, b := range lock["blocks"].([]any) {
			b := b.(map[string]any)
			if b["name"] == entry["name"] || sameRequest(b, entry) {
				mark, _ := b["installed_elsewhere"].(map[string]any)
				_, set := entry["installed_elsewhere"]
				switch {
				case mark == nil || set:
				case here:
					kept = fmt.Sprintf("; took off the mark that %s is installed elsewhere", b["name"])
				case b["name"] == entry["name"]:
					entry["installed_elsewhere"] = mark
					kept = fmt.Sprintf("; kept the mark that %s is installed elsewhere (%q), which -installed-here takes off", b["name"], mark["reason"])
				default:
					kept = fmt.Sprintf("; %s was marked as installed elsewhere and %s is not", b["name"], entry["name"])
				}
				continue
			}
			blocks = append(blocks, b)
		}
	}
	blocks = append(blocks, entry)
	if err := saveLock(path, policyDigest, blocks, unvetted); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s %s: %d block(s)%s", did, path, len(blocks), kept), nil
}

// numbers gives back v with every whole number an entry kept from the file
// as a number again. A file's numbers are read as text that is known to be
// a number, and would otherwise be written out in quotes.
func numbers(v any) any {
	switch v := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, x := range v {
			out[k] = numbers(x)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, x := range v {
			out[i] = numbers(x)
		}
		return out
	case json.Number:
		if i, err := v.Int64(); err == nil {
			return i
		}
	}
	return v
}

// saveLock writes a whole lockfile to path: the blocks sorted by name, and
// the list of dependencies that are not blocks when there is one.
func saveLock(path, policyDigest string, blocks []any, unvetted any) error {
	sort.SliceStable(blocks, func(i, j int) bool {
		return blocks[i].(map[string]any)["name"].(string) < blocks[j].(map[string]any)["name"].(string)
	})
	lock := map[string]any{"schema": "bricsen/lock/v0", "policy_digest": policyDigest, "blocks": blocks}
	if unvetted != nil {
		lock["unvetted"] = unvetted
	}
	if err := doc.Validate(doc.LockSchema, lock); err != nil {
		return fmt.Errorf("the lockfile would be off schema: %w", err)
	}
	var out bytes.Buffer
	out.WriteString(lockHeader)
	// One part at a time, so that the file reads top down in the order a
	// person looks for: what it is, which policy, the blocks, the rest.
	for _, key := range []string{"schema", "policy_digest", "blocks", "unvetted"} {
		if _, ok := lock[key]; !ok {
			continue
		}
		part, err := yaml.Marshal(map[string]any{key: numbers(lock[key])})
		if err != nil {
			return err
		}
		out.Write(part)
	}

	// Written beside the lockfile and moved over it, so that a run that
	// stops halfway leaves the old file whole.
	tmp, err := os.CreateTemp(filepath.Dir(path), ".bricsen.lock-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(out.Bytes()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return nil
}

// sameRequest says whether two lockfile entries were made for the same
// request, whatever block each holds.
func sameRequest(a, b map[string]any) bool {
	request := func(e map[string]any) map[string]any {
		selection, _ := e["selection"].(map[string]any)
		if selection == nil {
			return nil
		}
		// Through JSON, so that a list read from a file and one built in
		// memory compare alike.
		js, err := json.Marshal(selection["request"])
		if err != nil {
			return nil
		}
		var v map[string]any
		if json.Unmarshal(js, &v) != nil {
			return nil
		}
		// Each list is a set: the same capabilities in another order are
		// the same request.
		for key, list := range v {
			l, ok := list.([]any)
			if !ok {
				continue
			}
			l = append([]any(nil), l...)
			sort.Slice(l, func(i, j int) bool { return fmt.Sprint(l[i]) < fmt.Sprint(l[j]) })
			v[key] = l
		}
		return v
	}
	ra, rb := request(a), request(b)
	return ra != nil && reflect.DeepEqual(ra, rb)
}
