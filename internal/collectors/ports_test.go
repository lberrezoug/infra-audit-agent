package collectors

import (
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
)

const netHead = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

func proc(m fstest.MapFS, pid, exe, uid, cgroup string, inodes ...string) {
	d := "proc/" + pid + "/"
	if exe != "" {
		m[d+"exe"] = &fstest.MapFile{Data: []byte(exe), Mode: fs.ModeSymlink | 0o777}
	}
	m[d+"status"] = text("Name:\tx\nUid:\t" + uid + "\t" + uid + "\t" + uid + "\t" + uid + "\n")
	m[d+"cgroup"] = text("0::" + cgroup + "\n")
	m[d+"cmdline"] = text("x\x00--password=hunter2")
	m[d+"fd/0"] = &fstest.MapFile{Data: []byte("/dev/null"), Mode: fs.ModeSymlink | 0o777}
	for i, n := range inodes {
		m[d+"fd/"+string(rune('3'+i))] = &fstest.MapFile{Data: []byte("socket:[" + n + "]"), Mode: fs.ModeSymlink | 0o777}
	}
}

func TestPortOwners(t *testing.T) {
	line := func(addr, st, inode string) string {
		return "   0: " + addr + " 00000000:0000 " + st + " 00000000:00000000 00:00000000 00000000     0        0 " + inode + " 1 0 100 0 0 10 0\n"
	}
	m := fstest.MapFS{
		"etc/passwd": text("root:x:0:0::/:/bin/sh\nwww-data:x:33:33::/:/bin/sh\npostgres:x:70:70::/:/bin/sh\nj.doe:x:1000:1000::/:/bin/sh\n"),
		"proc/net/tcp": text(netHead + line("00000000:0050", "0A", "10") + line("0100007F:1538", "0A", "11") + line("00000000:0016", "0A", "12") +
			line("00000000:1F40", "0A", "13") + line("00000000:23F3", "0A", "14") + line("0100007F:9999", "01", "15") + line("00000000:0801", "0A", "0")),
		"proc/net/tcp6": text(netHead + line("00000000000000000000000000000000:0050", "0A", "16") + line("0000000000000000FFFF00000100007F:1F90", "0A", "17")),
		"proc/net/udp":  text(netHead + line("00000000:0035", "07", "18")),
	}
	proc(m, "1", "/usr/lib/systemd/systemd", "0", "/init.scope", "12")
	proc(m, "20", "/usr/sbin/nginx", "0", "/system.slice/nginx.service", "10", "16")
	proc(m, "21", "/usr/sbin/nginx", "33", "/system.slice/nginx.service", "10", "16")
	proc(m, "30", "/usr/lib/postgresql/17/bin/postgres", "70", "/system.slice/system-postgresql.slice/postgresql@17-main.service", "11")
	proc(m, "40", "/usr/sbin/sshd (deleted)", "0", "/system.slice/ssh.service", "12")
	proc(m, "50", "/usr/bin/python3.13", "1000", "/user.slice/user-1000.slice/user@1000.service/app.slice/jobs.service", "13")
	proc(m, "60", "/portainer", "0", "/system.slice/docker-"+strings.Repeat("ab", 32)+".scope", "14")
	proc(m, "70", "/opt/evil\nname", "0", "/", "17")

	ports := parseListening([]byte("tcp LISTEN 0 1 0.0.0.0:80 *:*\ntcp LISTEN 0 1 [::]:80 *:*\ntcp LISTEN 0 1 127.0.0.1:5432 *:*\ntcp LISTEN 0 1 0.0.0.0:22 *:*\ntcp LISTEN 0 1 0.0.0.0:8000 *:*\ntcp LISTEN 0 1 0.0.0.0:9203 *:*\ntcp LISTEN 0 1 0.0.0.0:2049 *:*\ntcp LISTEN 0 1 127.0.0.1:8080 *:*\nudp UNCONN 0 0 0.0.0.0:53 *:*\n"))
	if !withOwners(m, ports) {
		t.Fatal("not read")
	}
	want := []string{
		`{"account":"root","port":22,"program":"sshd","proto":"tcp","scope":"public","service":"ssh"}`,
		`{"account":"www-data","port":80,"program":"nginx","proto":"tcp","scope":"public","service":"nginx"}`,
		`{"port":2049,"proto":"tcp","scope":"public"}`,
		`{"account":"postgres","port":5432,"program":"postgres","proto":"tcp","scope":"local","service":"postgresql@17-main"}`,
		`{"port":8000,"program":"python3.13","proto":"tcp","scope":"public","service":"jobs"}`,
		`{"port":8080,"proto":"tcp","scope":"local"}`,
		`{"account":"root","container":true,"port":9203,"program":"portainer","proto":"tcp","scope":"public"}`,
		`{"port":53,"proto":"udp","scope":"public"}`,
	}
	for i, p := range ports {
		if got := asJSON(t, p); got != want[i] {
			t.Errorf("\n got %s\nwant %s", got, want[i])
		}
	}
	if strings.Contains(asJSON(t, ports), "hunter2") {
		t.Error("a command line left the server")
	}
	if withOwners(fstest.MapFS{}, ports) {
		t.Error("an unreadable /proc must be said")
	}
}

func TestLargeProcFilesAreNotLoaded(t *testing.T) {
	m := fstest.MapFS{"proc/net/tcp": text(strings.Repeat("x", 100))}
	if _, err := readUpTo(m, "proc/net/tcp", 99); err == nil {
		t.Error("a file over the limit was accepted")
	}
	if b, err := readUpTo(m, "proc/net/tcp", 100); err != nil || len(b) != 100 {
		t.Errorf("a file at the limit was refused: %v", err)
	}
	for _, n := range []string{"0", "1", "2"} {
		m["proc/7/fd/"+n] = text("")
	}
	if n := len(firstEntries(m, "proc/7/fd", 2)); n != 2 {
		t.Errorf("%d entries listed, want 2", n)
	}
	if firstEntries(m, "proc/8/fd", 2) != nil {
		t.Error("a program that ended has files")
	}
}
