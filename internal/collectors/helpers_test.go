package collectors

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"agent/internal/collect"
	"agent/internal/runner"
)

// lab returns the recorded output of one command of the lab capture.
func lab(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "lab", "cmd", name+".txt"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// labFS exposes the recorded files of the lab capture as the server root.
func labFS(t *testing.T) fstest.MapFS {
	t.Helper()
	root := filepath.Join("..", "..", "testdata", "lab", "files")
	m := fstest.MapFS{}
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			b, _ := os.ReadFile(p)
			rel, _ := filepath.Rel(root, p)
			m[filepath.ToSlash(rel)] = &fstest.MapFile{Data: b}
			if filepath.Base(rel) == "cmdline" && strings.HasPrefix(string(b), "php-fpm: master") { // the capture holds no link
				m[filepath.ToSlash(filepath.Dir(rel))+"/exe"] = &fstest.MapFile{Mode: fs.ModeSymlink, Data: []byte("/opt/plesk/php/8.4/sbin/php-fpm")}
			}
		}
		return nil
	})
	m["usr/sbin/plesk"] = &fstest.MapFile{}
	if b, ok := m["boot.list"]; ok {
		for _, n := range strings.Fields(string(b.Data)) {
			m["boot/"+n] = &fstest.MapFile{}
		}
	}
	return m
}

// labRunner replays every recorded command; file names use "_" between the id and its arguments.
func labRunner(t *testing.T) runner.Runner {
	t.Helper()
	dir := filepath.Join("..", "..", "testdata", "lab", "cmd")
	entries, _ := os.ReadDir(dir)
	out := map[string]runner.Result{}
	for _, e := range entries {
		n := e.Name()
		if !strings.HasSuffix(n, ".txt") {
			continue
		}
		b, _ := os.ReadFile(filepath.Join(dir, n))
		key := strings.ReplaceAll(strings.TrimSuffix(n, ".txt"), "_", " ")
		out[key] = runner.Result{Stdout: b}
	}
	return runner.NewFake(out)
}

func labDeps(t *testing.T) collect.Deps {
	return collect.Deps{Run: labRunner(t), FS: labFS(t)}
}
