package collectors

import (
	"fmt"
	"io/fs"
	"testing"
	"testing/fstest"
)

func TestMailScannersReadWhatRuns(t *testing.T) {
	m := fstest.MapFS{"proc/self": {Data: []byte("x")}}
	for i, n := range []string{"clamd", "/usr/sbin/amavi", "/usr/sbin/spamd", "nginx", "rspamd"} {
		m[fmt.Sprintf("proc/%d/comm", i+1)] = &fstest.MapFile{Data: []byte(n + "\n")}
		m[fmt.Sprintf("proc/%d/exe", i+1)] = &fstest.MapFile{Mode: fs.ModeSymlink, Data: []byte([]string{"/usr/sbin/clamd", "/usr/bin/perl", "/usr/bin/perl5.36", "/usr/sbin/nginx", "/usr/bin/rspamd"}[i])}
	}
	av, spam, ok := mailScanners(m)
	if !ok || fmt.Sprint(av) != "[clamav]" || fmt.Sprint(spam) != "[spamassassin rspamd amavis]" {
		t.Fatalf("%v %v %v", av, spam, ok)
	}
	if _, _, ok := mailScanners(fstest.MapFS{}); ok {
		t.Fatal("no /proc must be unknown")
	}
}
