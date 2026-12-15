// Package buildinfo holds the version stamped into the binary at build time.
package buildinfo

import (
	"fmt"
	"runtime"
)

// Version is replaced at build time with -ldflags "-X agent/internal/buildinfo.Version=...".
var Version = "dev"

// String returns a one-line description of the build.
func String() string {
	return fmt.Sprintf("agent %s (%s/%s)", Version, runtime.GOOS, runtime.GOARCH)
}
