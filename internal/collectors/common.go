package collectors

import (
	"context"
	"fmt"
	"io/fs"
	"regexp"
	"strings"

	"agent/internal/collect"
	"agent/internal/privacy"
)

// hiddenText replaces a string that hosted sites control (a folder name, a
// site address) when the privacy filter would refuse it: one value is
// hidden instead of the whole document being refused.
const hiddenText = privacy.Hidden

// maxSiteText bounds one text chosen by a hosted site: it must not take the
// room of the facts about the others.
const maxSiteText = 512

// siteText returns s, or hiddenText when the privacy filter would refuse it or
// when it is longer than any real name.
func siteText(key, s string) string {
	if len(s) > maxSiteText || privacy.Leaks(key, s) {
		return hiddenText
	}
	return s
}

var strictVersionRe = regexp.MustCompile(`^\d{1,5}(\.\d{1,5}){1,3}(-[A-Za-z0-9]{1,16}(\.[A-Za-z0-9]{1,16}){0,3})?$`)

// siteVersion returns a version read from files hosted sites control
// (leading "v" removed) when it has a strict version form, or "" (unknown).
func siteVersion(s string) string {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	if !strictVersionRe.MatchString(s) || privacy.Leaks("version", s) {
		return ""
	}
	return s
}

// run returns the standard output of an allowlisted command, or an error
// when it failed to run, its output was cut at runner.MaxOutput or it
// exited with a non-zero code.
func run(ctx context.Context, d collect.Deps, id string, extra ...string) ([]byte, error) {
	res, err := d.Run.Run(ctx, id, extra...)
	if err != nil {
		return nil, err
	}
	if res.Truncated {
		return nil, fmt.Errorf("%s output was truncated", id)
	}
	if res.ExitCode != 0 {
		return res.Stdout, fmt.Errorf("%s exited with code %d", id, res.ExitCode)
	}
	return res.Stdout, nil
}

// hasPlesk tells whether the server is managed by Plesk (same file as the inventory).
func hasPlesk(d collect.Deps) bool {
	_, err := fs.Stat(d.FS, "usr/sbin/plesk")
	return err == nil
}

func toAny[T any](xs []T) []any {
	out := make([]any, 0, len(xs))
	for _, x := range xs {
		out = append(out, x)
	}
	return out
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
