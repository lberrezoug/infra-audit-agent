package buildinfo

import (
	"runtime"
	"strings"
	"testing"
)

func TestStringContainsVersionAndPlatform(t *testing.T) {
	s := String()
	if !strings.Contains(s, "dev") || !strings.Contains(s, runtime.GOOS) {
		t.Fatalf("unexpected build string %q", s)
	}
}
