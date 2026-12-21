package collectors

import (
	"fmt"
	"testing"
	"testing/fstest"
)

func TestMailScannersReadWhatRuns(t *testing.T) {
	m := fstest.MapFS{"proc/self": {Data: []byte("x")}}
	for i, n := range []string{"clamd", "/usr/sbin/amavi", "/usr/sbin/spamd", "nginx", "rspamd"} {
		m[fmt.Sprintf("proc/%d/comm", i+1)] = &fstest.MapFile{Data: []byte(n + "\n")}
	}
	av, spam, ok := mailScanners(m)
	if !ok || fmt.Sprint(av) != "[clamav]" || fmt.Sprint(spam) != "[spamassassin rspamd amavis]" {
		t.Fatalf("%v %v %v", av, spam, ok)
	}
	if _, _, ok := mailScanners(fstest.MapFS{}); ok {
		t.Fatal("no /proc must be unknown")
	}
}
