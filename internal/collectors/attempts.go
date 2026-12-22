package collectors

import (
	"bufio"
	"context"
	"errors"
	"io"
	"io/fs"
	"regexp"
	"strconv"
	"strings"
	"time"

	"agent/internal/collect"
	"agent/internal/safefs"
)

// maxPanelLog bounds what is read of the log of the panel.
const maxPanelLog = 256 << 20

const (
	panelLogDir  = "var/log/plesk"
	panelLogName = "panel.log"
)

var (
	// The pattern of the "plesk-panel" filter Plesk ships for Fail2ban, seen on
	// the lab: the login is typed by the visitor, only the end is trusted.
	panelFailRe = regexp.MustCompile(`^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})[^\]]*\] .*Failed login attempt with login '.*' from IP ([0-9A-Fa-f:.]+)$`)
	panelTimeRe = regexp.MustCompile(`^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})`)
	bansRe      = regexp.MustCompile(`^(\d+),(\d+)$`)
)

// recentBans reads how many addresses Fail2ban banned in the last 24 hours, from
// its own database; nil when it cannot be read.
func recentBans(ctx context.Context, d collect.Deps) map[string]any {
	out, err := run(ctx, d, "f2b-bans")
	if err != nil {
		return nil
	}
	m := bansRe.FindStringSubmatch(strings.TrimSpace(string(out)))
	if m == nil {
		return nil
	}
	banned, err1 := strconv.Atoi(m[1])
	again, err2 := strconv.Atoi(m[2])
	if err1 != nil || err2 != nil {
		return nil
	}
	return map[string]any{"addresses": banned, "repeat_offenders": again}
}

// panelAttempts counts the refused logins to the panel in the last 24 hours:
// counters only. "partial" says the log starts later than that while older logs
// exist, so the count is a minimum. Nil when the log cannot be read.
func panelAttempts(ctx context.Context, fsys fs.FS, now time.Time) map[string]any {
	f, err := safefs.Open(fsys, panelLogDir+"/"+panelLogName)
	if err != nil {
		return nil
	}
	defer f.Close()
	since := now.Add(-24 * time.Hour)
	failed, sources := 0, map[string]struct{}{}
	var first time.Time
	in := &io.LimitedReader{R: f, N: maxPanelLog + 1}
	br := bufio.NewReaderSize(in, 64<<10)
	for n, cut := 0, false; ; n++ {
		if n%1024 == 0 && ctx.Err() != nil {
			return nil
		}
		b, err := br.ReadSlice('\n')
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) && !errors.Is(err, io.EOF) {
			return nil
		}
		// The rest of a line longer than the buffer is not a line of its own.
		if whole := !cut; whole {
			l := strings.TrimRight(string(b), "\r\n")
			if first.IsZero() {
				if m := panelTimeRe.FindStringSubmatch(l); m != nil {
					first, _ = time.ParseInLocation(time.DateTime, m[1], now.Location())
				}
			}
			if m := panelFailRe.FindStringSubmatch(l); m != nil {
				if t, err := time.ParseInLocation(time.DateTime, m[1], now.Location()); err == nil && !t.Before(since) && !t.After(now.Add(time.Hour)) {
					failed++
					sources[m[2]] = struct{}{}
				}
			}
		}
		cut = errors.Is(err, bufio.ErrBufferFull)
		if errors.Is(err, io.EOF) {
			break
		}
	}
	if in.N <= 0 {
		return nil // too large: the newest lines, at the end, were not read
	}
	partial := false
	if first.IsZero() || first.After(since) {
		entries, err := safefs.ReadDir(fsys, panelLogDir, 1000)
		if err != nil {
			partial = true
		}
		for _, e := range entries {
			partial = partial || strings.HasPrefix(e.Name(), panelLogName+".")
		}
	}
	return map[string]any{"failed": failed, "sources": len(sources), "partial": partial}
}
