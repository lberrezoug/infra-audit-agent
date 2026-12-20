package permanent

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOutboxPutListPrune(t *testing.T) {
	box := Outbox{Dir: filepath.Join(t.TempDir(), "outbox")}
	now := time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC)
	old, _ := box.Put([]byte("old"), now.Add(-49*time.Hour), false)
	if _, err := box.Put([]byte("new"), now, true); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(box.Dir, "notes.txt"), []byte("x"), 0o600)
	items, err := box.List()
	if err != nil || len(items) != 2 || items[0].Path != old || !items[1].Deep {
		t.Fatalf("list %+v %v", items, err)
	}
	if info, _ := os.Stat(old); info.Mode().Perm() != 0o600 {
		t.Fatal("audit readable by others")
	}
	if n, _ := box.Prune(now); n != 1 {
		t.Fatalf("pruned %d", n)
	}
	for i := 0; i < OutboxMaxFiles+3; i++ {
		_, _ = box.Put([]byte("x"), now.Add(time.Duration(i)*time.Second), false)
	}
	_, _ = box.Prune(now)
	if items, _ := box.List(); len(items) != OutboxMaxFiles {
		t.Fatalf("kept %d", len(items))
	}
}

func TestConfigRefusesAKeyReadableByOthers(t *testing.T) {
	p := Paths{Root: t.TempDir()}
	_ = os.MkdirAll(p.ConfDir(), 0o700)
	if err := p.SaveConfig(Config{Platform: "https://x.example", KeyID: "k", Schedule: DefaultSchedule}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.Key(), []byte("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.LoadConfig(); err == nil {
		t.Fatal("key mode 0644 accepted")
	}
	_ = os.Chmod(p.Key(), 0o600)
	if _, _, err := p.LoadConfig(); err != nil {
		t.Fatal(err)
	}
}
