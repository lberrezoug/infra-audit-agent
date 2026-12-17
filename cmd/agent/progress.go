package main

import (
	"bufio"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"time"

	"agent/internal/collect"
	"agent/internal/report"
)

// labels say, in plain words, what each collector reads.
var labels = map[string]string{
	"system":    "system, updates and resources",
	"security":  "access and protection settings",
	"integrity": "integrity of system files and websites",
	"plesk":     "Plesk panel and license",
	"web":       "websites, PHP and certificates",
	"mail":      "mail settings and mail logs (counters only)",
	"database":  "database settings",
	"backups":   "backup schedules and results",
	"apps":      "Laravel and Node.js applications",
	"exposure":  "what the Internet sees of the websites",
	"wordpress": "WordPress sites",
}

// progress prints one line per step on w: what is read, then how it ended.
func progress(w io.Writer) func(int, int, string, bool, report.Status, time.Duration) {
	return func(step, total int, name string, done bool, status report.Status, took time.Duration) {
		label := labels[name]
		if label == "" {
			label = name
		}
		if !done {
			fmt.Fprintf(w, "[%2d/%d] Reading %s ... ", step, total, label)
			return
		}
		switch status {
		case report.StatusOK:
			fmt.Fprintf(w, "done (%s)\n", took.Round(time.Second))
		case report.StatusNotApplicable:
			fmt.Fprintln(w, "not present on this server")
		default:
			fmt.Fprintln(w, "partly unreadable (reported as unknown)")
		}
	}
}

// announce says that nothing is changed and what was found on the server.
func announce(w io.Writer, fsys fs.FS, env collect.Env, version string) {
	fmt.Fprintf(w, "Reperio audit agent %s - read only: nothing is changed on this server.\n", version)
	found := []string{osName(fsys)}
	for _, x := range []struct {
		ok   bool
		name string
	}{{env.HasPlesk, "Plesk"}, {env.HasMariaDB, "MariaDB/MySQL"}, {env.HasPostfix, "Postfix"}} {
		if x.ok {
			found = append(found, x.name)
		}
	}
	fmt.Fprintf(w, "Detected: %s\n", strings.Join(found, ", "))
}

// osName reads PRETTY_NAME of os-release, kept to printable ASCII.
func osName(fsys fs.FS) string {
	f, err := fsys.Open("etc/os-release")
	if err != nil {
		return "unknown system"
	}
	defer f.Close()
	sc := bufio.NewScanner(io.LimitReader(f, 64<<10))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "PRETTY_NAME="); ok {
			v = strings.Map(func(r rune) rune {
				if r < 0x20 || r > 0x7e {
					return -1
				}
				return r
			}, strings.Trim(v, `"'`))
			if len(v) > 60 {
				v = v[:60]
			}
			if v != "" {
				return v
			}
		}
	}
	return "unknown system"
}
