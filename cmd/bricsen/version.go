package main

import (
	"fmt"
	"io"
	"runtime"
	"runtime/debug"
)

// Version is the version of this source. The release workflow reads it from
// this line, names the release after it, and refuses a version that already
// has a tag. Raise it in the change that is to be released.
const Version = "0.1.1"

// versionCmd prints the version, then what the build knows of itself: the
// commit it was built from, where the build recorded one, and the platform.
func versionCmd(stdout io.Writer) int {
	fmt.Fprintf(stdout, "bricsen %s\n", Version)
	if info, ok := debug.ReadBuildInfo(); ok {
		var commit string
		var modified bool
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				commit = s.Value
			case "vcs.modified":
				modified = s.Value == "true"
			}
		}
		if commit != "" {
			if modified {
				commit += " with changes that were not committed"
			}
			fmt.Fprintf(stdout, "commit %s\n", commit)
		}
	}
	fmt.Fprintf(stdout, "%s %s/%s\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
	return 0
}
