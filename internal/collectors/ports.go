package collectors

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"agent/internal/privacy"
)

// The program behind each open port, read from /proc (proc_net_tcp(5),
// proc_pid_fd(5)): its name, its account and its service. Its command line is
// never read: it can hold a password.

const (
	maxPortProcs = 32768
	maxPortFiles = 1 << 20 // open files looked at, all programs together
	maxProcFiles = 1 << 16 // of one program: a listening socket is among its first files
	maxNetFile   = 16 << 20
)

// portOwner is what holds a port.
type portOwner struct {
	program, account, unit string
	container              bool
}

var (
	programRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	unitRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@:_.+-]{0,127}$`)
	containerRe = regexp.MustCompile(`(^|/)(docker-|libpod-|cri-containerd-)?[0-9a-f]{64}(\.scope)?(/|$)`)
	socketRe    = regexp.MustCompile(`^socket:\[(\d+)\]$`)
)

// portOwners maps "proto/port/scope" to its program; ok is false when /proc
// could not be read to the end.
func portOwners(fsys fs.FS) (owners map[string]portOwner, ok bool) {
	wanted, ok := listeners(fsys)
	if !ok {
		return nil, false
	}
	entries, err := fs.ReadDir(fsys, "proc")
	if err != nil {
		return nil, false
	}
	var pids []int
	for _, e := range entries {
		if n, err := strconv.Atoi(e.Name()); err == nil && n > 0 {
			pids = append(pids, n)
		}
	}
	if len(pids) > maxPortProcs {
		return nil, false
	}
	sort.Ints(pids)
	holders := map[string][]int{}
	files := 0
	for _, pid := range pids {
		dir := fmt.Sprintf("proc/%d/fd", pid)
		fds := firstEntries(fsys, dir, maxProcFiles) // none when it ended during the reading
		if files += len(fds); files > maxPortFiles {
			return nil, false
		}
		mine := map[string]bool{}
		for _, fd := range fds {
			to, err := fs.ReadLink(fsys, dir+"/"+fd.Name())
			if err != nil {
				continue
			}
			if m := socketRe.FindStringSubmatch(to); m != nil {
				if key, found := wanted[m[1]]; found && !mine[key] {
					mine[key] = true
					holders[key] = append(holders[key], pid)
				}
			}
		}
	}
	accounts := map[int]string{}
	for name, uid := range passwdUIDs(fsys) {
		if old, found := accounts[uid]; !found || name < old {
			accounts[uid] = name
		}
	}
	owners = map[string]portOwner{}
	for key, held := range holders {
		owners[key] = ownerOf(fsys, held, accounts)
	}
	return owners, true
}

// firstEntries lists at most limit entries of a folder, without loading the others.
func firstEntries(fsys fs.FS, dir string, limit int) []fs.DirEntry {
	f, err := fsys.Open(dir)
	if err != nil {
		return nil
	}
	defer f.Close() // #nosec G104 -- read only
	d, ok := f.(fs.ReadDirFile)
	if !ok {
		return nil
	}
	entries, _ := d.ReadDir(limit)
	return entries
}

// readUpTo reads a file of at most limit bytes, and refuses a larger one without loading it.
func readUpTo(fsys fs.FS, name string, limit int64) ([]byte, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close() // #nosec G104 -- read only
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = fmt.Errorf("%s: too large", name)
	}
	return b, err
}

// listeners maps the inode of each listening socket to "proto/port/scope".
func listeners(fsys fs.FS) (map[string]string, bool) {
	out := map[string]string{}
	read := false
	for _, t := range []struct{ file, proto, state string }{{"tcp", "tcp", "0A"}, {"tcp6", "tcp", "0A"}, {"udp", "udp", "07"}, {"udp6", "udp", "07"}} {
		// proc/net is a link to the folder of the process that reads it.
		b, err := readUpTo(fsys, "proc/net/"+t.file, maxNetFile)
		if err != nil {
			if t.file == "tcp" {
				return nil, false
			}
			continue // no IPv6
		}
		read = true
		for _, l := range strings.Split(string(b), "\n")[1:] {
			f := strings.Fields(l)
			if len(f) < 10 || f[3] != t.state || f[9] == "0" {
				continue
			}
			host, port, ok := procAddr(f[1])
			if ok {
				out[f[9]] = fmt.Sprintf("%s/%d/%s", t.proto, port, scope(host))
			}
		}
	}
	return out, read
}

// procAddr reads "0100007F:1F90": the address in groups of four bytes, each
// written backwards on the processors the agent runs on, then the port.
func procAddr(s string) (host string, port int, ok bool) {
	a, p, _ := strings.Cut(s, ":")
	b, err := hex.DecodeString(a)
	n, perr := strconv.ParseUint(p, 16, 16)
	if err != nil || perr != nil || (len(b) != 4 && len(b) != 16) {
		return "", 0, false
	}
	for i := 0; i < len(b); i += 4 {
		binary.BigEndian.PutUint32(b[i:], binary.LittleEndian.Uint32(b[i:]))
	}
	addr, _ := netip.AddrFromSlice(b)
	addr = addr.Unmap()
	if addr.IsUnspecified() {
		return "*", int(n), true
	}
	return addr.String(), int(n), true
}

// ownerOf describes the processes that hold one port. systemd holds the port
// of a service it starts on demand: the service itself is preferred. A server
// started as root usually answers through workers of another account: that
// account is the one given.
func ownerOf(fsys fs.FS, pids []int, accounts map[int]string) portOwner {
	if len(pids) > 1 && pids[0] == 1 {
		pids = pids[1:]
	}
	o := portOwner{}
	uid := -1
	for _, pid := range pids {
		dir := fmt.Sprintf("proc/%d", pid)
		program := ""
		if to, err := fs.ReadLink(fsys, dir+"/exe"); err == nil {
			program = path.Base(strings.TrimSuffix(to, " (deleted)")) // replaced by an update while it runs
		}
		if o.program == "" {
			if !programRe.MatchString(program) || privacy.Leaks("program", program) {
				continue
			}
			o.program = program
			o.unit, o.container = unitOf(fsys, dir+"/cgroup")
		} else if program != o.program {
			continue
		}
		if n := uidOf(fsys, dir+"/status"); n >= 0 && (uid < 0 || (uid == 0 && n > 0)) {
			uid = n
		}
	}
	switch {
	case uid == 0:
		o.account = "root"
	case uid > 0 && !o.container: // the accounts of a container are its own
		o.account = accountName(accounts[uid])
	}
	return o
}

func uidOf(fsys fs.FS, name string) int {
	b, err := fs.ReadFile(fsys, name)
	if err != nil {
		return -1
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "Uid:"); ok {
			if f := strings.Fields(v); len(f) > 1 {
				if n, err := strconv.Atoi(f[1]); err == nil { // the one in force
					return n
				}
			}
		}
	}
	return -1
}

// unitOf reads the systemd service of a process, or tells it runs in a container.
func unitOf(fsys fs.FS, name string) (unit string, container bool) {
	b, err := fs.ReadFile(fsys, name)
	if err != nil {
		return "", false
	}
	for _, l := range strings.Split(string(b), "\n") {
		p := strings.SplitN(l, ":", 3) // cgroups(7): "0::/system.slice/nginx.service"
		if len(p) != 3 {
			continue
		}
		if containerRe.MatchString(p[2]) {
			return "", true
		}
		for _, part := range strings.Split(p[2], "/") {
			if u, ok := strings.CutSuffix(part, ".service"); ok && unitRe.MatchString(u) && !strings.HasPrefix(u, "user@") && !privacy.Leaks("unit", u) {
				unit = u
			}
		}
	}
	return unit, false
}

// withOwners adds the program of each port to the list of parseListening.
func withOwners(fsys fs.FS, list []any) bool {
	owners, ok := portOwners(fsys)
	if !ok {
		return false
	}
	for _, x := range list {
		s := x.(map[string]any)
		o, found := owners[fmt.Sprintf("%s/%d/%s", s["proto"], s["port"], s["scope"])]
		if !found {
			continue // held by the kernel, or opened since
		}
		for k, v := range map[string]string{"program": o.program, "account": o.account, "service": o.unit} {
			if v != "" {
				s[k] = v
			}
		}
		if o.container {
			s["container"] = true
		}
	}
	return true
}
