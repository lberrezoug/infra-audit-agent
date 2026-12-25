package scan

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/fstest"
	"time"
)

var now = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func file(s string, age time.Duration) *fstest.MapFile {
	return &fstest.MapFile{Data: []byte(s), ModTime: now.Add(-age)}
}

const day = 24 * time.Hour

// Healthy code seen on the lab: the words alone must not raise an alert.
const (
	wpPclzip   = "<?php\n$v = gzinflate($data);\n$x = base64_decode($header);\n"
	laravelEnv = "<?php\nreturn eval($code);\n$r = base64_decode($payload);\n"
	shellEval  = "<?php @eval(base64_decode('ZWNobyAndGVzdCc7')); ?>"
	shellPost  = "<?php system($_POST['c']); ?>"
	shellAt    = "<?php @assert( @str_rot13($_COOKIE['x'])); ?>"
)

func labSites() fstest.MapFS {
	blob := strings.Repeat("QUJD", 400)
	return fstest.MapFS{
		"var/www/vhosts/wp.test/httpdocs/wp-admin/includes/class-pclzip.php":                 file(wpPclzip, 400*day),
		"var/www/vhosts/wp.test/httpdocs/wp-includes/js/tinymce/plugins/x.php":               file(laravelEnv, 2*day),
		"var/www/vhosts/wp.test/httpdocs/wp-content/uploads/2026/logo.png":                   file("\x89PNG....", day),
		"var/www/vhosts/php.test/httpdocs/index.php":                                         file("<?php echo 1;", day),
		"var/www/vhosts/php.test/httpdocs/cache/wp-tmp.php":                                  file(shellEval, 3*day),
		"var/www/vhosts/php.test/httpdocs/old.PHtml":                                         file(shellPost, 90*day),
		"var/www/vhosts/php.test/httpdocs/favicon_a1b2.ico":                                  file("\x00\x00<?php echo 'x'; ?>", day),
		"var/www/vhosts/php.test/httpdocs/blob.php":                                          file("<?php $a='"+blob+"'; eval(base64_decode($a));", day),
		"var/www/vhosts/php.test/httpdocs/data.php":                                          file("<?php $a='"+blob+"';", day),
		"var/www/vhosts/php.test/laravel.php.test/vendor/psy/psysh/src/ExecutionClosure.php": file(laravelEnv, day),
		"var/www/vhosts/system/php.test/conf/x.php":                                          file(shellEval, day),
		"var/www/vhosts/default/htdocs/index.php":                                            file(shellEval, day),
		"var/www/vhosts/chroot/bin/x.php":                                                    file(shellEval, day),
		"var/www/vhosts/Bad_Name/httpdocs/a.php":                                             file(shellAt, day),
		"var/www/vhosts/php.test/httpdocs/README.txt":                                        file(shellEval, day),
	}
}

func site(r Result, name string) Site {
	for _, s := range r.Sites {
		if s.Domain == name {
			return s
		}
	}
	return Site{}
}

func TestSitesFindsShellsAndIgnoresHealthyCode(t *testing.T) {
	r := Sites(context.Background(), labSites(), now, DefaultLimits)
	if r.Status != StatusOK {
		t.Fatalf("status = %s", r.Status)
	}
	wp := site(r, "wp.test")
	if wp.PHPFiles != 2 || wp.Suspicious != 0 || wp.ImagesWithPHP != 0 {
		t.Errorf("healthy WordPress flagged: %+v", wp)
	}
	php := site(r, "php.test")
	// cache/wp-tmp.php, old.PHtml, blob.php; not data.php, index.php, psysh.
	if php.PHPFiles != 6 || php.Suspicious != 3 || php.SuspiciousRecent != 2 || php.ImagesWithPHP != 1 {
		t.Errorf("php.test = %+v", php)
	}
	if o := site(r, "other"); o.Suspicious != 1 {
		t.Errorf("a directory that is not a domain name goes to other: %+v", r.Sites)
	}
	for _, s := range r.Sites {
		if s.Domain == "system" || s.Domain == "default" || s.Domain == "chroot" {
			t.Errorf("Plesk directory %s scanned", s.Domain)
		}
	}
	if r.FilesScanned != 11 { // PHP files and images only
		t.Errorf("files scanned = %d", r.FilesScanned)
	}
}

func TestSitesNeverFollowLinks(t *testing.T) {
	m := fstest.MapFS{
		"var/www/vhosts/a.test":                 &fstest.MapFile{Data: []byte("/etc"), Mode: fs.ModeSymlink},
		"var/www/vhosts/b.test/httpdocs/x.php":  &fstest.MapFile{Data: []byte("/root/shell.php"), Mode: fs.ModeSymlink},
		"var/www/vhosts/b.test/httpdocs/up":     &fstest.MapFile{Data: []byte("/"), Mode: fs.ModeSymlink},
		"var/www/vhosts/b.test/httpdocs/ok.php": file("<?php echo 1;", day),
		"root/shell.php":                        file(shellEval, day),
	}
	r := Sites(context.Background(), m, now, DefaultLimits)
	if r.Status != StatusOK || site(r, "a.test").PHPFiles != 0 || site(r, "b.test").PHPFiles != 1 || site(r, "b.test").Suspicious != 0 {
		t.Errorf("links followed: %+v", r)
	}
}

func TestSitesStopsAtBounds(t *testing.T) {
	m := labSites()
	l := DefaultLimits
	l.MaxFiles = 3
	if r := Sites(context.Background(), m, now, l); r.Status != StatusTooLarge || r.Sites != nil {
		t.Errorf("file bound: %+v", r)
	}
	l = DefaultLimits
	l.MaxBytes = 50
	// The sites scanned to the end are kept; the one stopped and the rest are
	// counted (the stopped one is kept too when it already found something).
	r := Sites(context.Background(), m, now, l)
	if r.Status != StatusTooLarge || r.NotScanned == 0 || len(r.Sites)+r.NotScanned > len(labSiteNames(m))+1 {
		t.Errorf("byte bound: %+v", r)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r := Sites(ctx, m, now, DefaultLimits); r.Status != StatusTimeout || r.Sites != nil {
		t.Errorf("deadline: %+v", r)
	}
}

func TestSitesWithoutVhosts(t *testing.T) {
	if r := Sites(context.Background(), fstest.MapFS{}, now, DefaultLimits); r.Status != StatusMissing {
		t.Errorf("status = %s", r.Status)
	}
}

func TestSitesOutputHasNoPath(t *testing.T) {
	b, _ := json.Marshal(Sites(context.Background(), labSites(), now, DefaultLimits))
	for _, bad := range []string{"httpdocs", ".php", "wp-tmp", "favicon"} {
		if strings.Contains(string(b), bad) {
			t.Errorf("output contains %q: %s", bad, b)
		}
	}
}

// failFS fails to open the files and to list the directories it names.
type failFS struct {
	fstest.MapFS
	bad map[string]bool
}

func (f failFS) Open(name string) (fs.File, error) {
	if f.bad[name] {
		return nil, fs.ErrPermission
	}
	return f.MapFS.Open(name)
}

func (f failFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if f.bad[name] {
		return nil, fs.ErrPermission
	}
	return f.MapFS.ReadDir(name)
}

func TestSitesCountsWhatCouldNotBeRead(t *testing.T) {
	m := fstest.MapFS{
		"var/www/vhosts/a.test/httpdocs/ok.php":     file("<?php echo 1;", day),
		"var/www/vhosts/a.test/httpdocs/locked.php": file(shellEval, day),
		"var/www/vhosts/a.test/private/x/shell.php": file(shellEval, day),
	}
	f := failFS{m, map[string]bool{"var/www/vhosts/a.test/httpdocs/locked.php": true, "var/www/vhosts/a.test/private": true}}
	r := Sites(context.Background(), f, now, DefaultLimits)
	if s := site(r, "a.test"); r.Status != StatusOK || s.Unreadable != 2 || s.Suspicious != 0 {
		t.Errorf("unreadable not counted: %+v", r)
	}
}

func TestSitesReadsHeadAndTailOfLargeFiles(t *testing.T) {
	pad := strings.Repeat("// padding\n", 400)
	m := fstest.MapFS{
		"var/www/vhosts/a.test/httpdocs/tail.php": file("<?php\n"+pad+shellEval, day),
		"var/www/vhosts/a.test/httpdocs/head.php": file(shellPost+pad, day),
		"var/www/vhosts/a.test/httpdocs/mid.php":  file("<?php\n"+pad+shellEval+pad, day),
	}
	l := DefaultLimits
	l.MaxFileBytes = 2000
	r := Sites(context.Background(), m, now, l)
	// The middle of a large file is not read: a known gap.
	if s := site(r, "a.test"); s.Suspicious != 2 || s.SkippedLarge != 3 || r.BytesRead > 3*2001 { // plus one joining newline per file
		t.Errorf("large files: %+v", r)
	}
}

func TestLongLiteralWithAnUnrelatedAssertIsHealthy(t *testing.T) {
	font := "<?php\n$font = '" + strings.Repeat("QUJD", 400) + "';\nassert($size > 0);\n$x = base64_decode($y);\n"
	if Suspicious([]byte(font)) {
		t.Error("a font table with an assert elsewhere is flagged")
	}
	shell := "<?php $a = base64_decode('" + strings.Repeat("QUJD", 400) + "'); eval($a);"
	if !Suspicious([]byte(shell)) {
		t.Error("a decoded blob on one line is not flagged")
	}
}

func TestIsPHP(t *testing.T) {
	for name, want := range map[string]bool{
		"a.php": true, "a.PHP": true, "a.php3": true, "a.php5": true, "a.php8": true, "a.pht": true,
		"a.phtml": true, "a.phar": true, "a.php9": false, "a.phps": false, "a.html": false, "php": false,
	} {
		if got := IsPHP(name); got != want {
			t.Errorf("IsPHP(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestPHPInStaticFolders(t *testing.T) {
	fsys := fstest.MapFS{
		// A hacked upload form: shells under uploads, images and css.
		"var/www/vhosts/app.test/httpdocs/assets/uploads/attachment/x/index.php": file("<?php echo 'fm';", day),
		"var/www/vhosts/app.test/httpdocs/assets/frontend/img/logs/index.php":    file("<?php echo 'fm';", day),
		"var/www/vhosts/app.test/httpdocs/assets/common/CSS/migrations/a.phtml":  file("<?php echo 'fm';", day),
		"var/www/vhosts/app.test/httpdocs/uploads/comment-then-code.php":         file("<?php // x ?><?php system($_GET['c']);", day),
		// Healthy: code folders, packages, "Silence is golden", guarded data, fonts.
		"var/www/vhosts/app.test/httpdocs/index.php":                                 file("<?php echo 1;", day),
		"var/www/vhosts/app.test/httpdocs/@core/vendor/x/css/a.php":                  file("<?php echo 1;", day),
		"var/www/vhosts/app.test/httpdocs/node_modules/y/images/b.php":               file("<?php echo 1;", day),
		"var/www/vhosts/app.test/httpdocs/@core/storage/fonts/open-sans.ufm.php":     file("<?php return [];", day),
		"var/www/vhosts/wp.test/httpdocs/wp-content/uploads/index.php":               file("<?php\n// Silence is golden.\n", day),
		"var/www/vhosts/wp.test/httpdocs/wp-content/uploads/sec/index.php":           file("<?php /* nothing */ ?>\n", day),
		"var/www/vhosts/wp.test/httpdocs/wp-content/uploads/sucuri/sucuri-audit.php": file("<?php exit(0); ?>\n{\"log\":1}", day),
		"var/www/vhosts/wp.test/httpdocs/wp-content/uploads/sucuri/hidden.php":       file("<?php exit; ?>\n<?php system($x);", day),
		"var/www/vhosts/wp.test/httpdocs/wp-content/plugins/p/assets/settings.php":   file("<?php echo 1;", day),
	}
	r := Sites(context.Background(), fsys, now, DefaultLimits)
	if r.Status != StatusOK {
		t.Fatalf("status %s", r.Status)
	}
	if got := site(r, "app.test").PHPInStaticDirs; got != 4 {
		t.Errorf("app.test: %d, want 4", got)
	}
	if got := site(r, "wp.test").PHPInStaticDirs; got != 1 {
		t.Errorf("wp.test: %d, want 1 (the code after an exit)", got)
	}
}

func TestInStaticDir(t *testing.T) {
	for p, want := range map[string]bool{
		"var/www/vhosts/a.test/httpdocs/wp-content/uploads/2026/x.php": true,
		"var/www/vhosts/a.test/httpdocs/img/x.php":                     true,
		"var/www/vhosts/a.test/httpdocs/images.php":                    false,
		"var/www/vhosts/a.test/httpdocs/lib/vendor/css/x.php":          false,
		"var/www/vhosts/a.test/httpdocs/assets/js/x.php":               false,
	} {
		if got := InStaticDir(p); got != want {
			t.Errorf("%s: %v", p, got)
		}
	}
}

func labSiteNames(m fstest.MapFS) map[string]bool {
	names := map[string]bool{}
	for p := range m {
		if rest, ok := strings.CutPrefix(p, "var/www/vhosts/"); ok {
			if i := strings.Index(rest, "/"); i > 0 && !notSites[rest[:i]] {
				names[rest[:i]] = true
			}
		}
	}
	return names
}

func TestVeryLargeImagesAreReadOnlyAtBothEnds(t *testing.T) {
	big := make([]byte, 9<<20)
	copy(big[len(big)-100:], "<?php system($_GET[1]); ?>")
	m := fstest.MapFS{"var/www/vhosts/x.test/httpdocs/a.jpg": {Data: big}}
	r := Sites(context.Background(), m, now, DefaultLimits)
	if r.Status != StatusOK || site(r, "x.test").ImagesWithPHP != 1 || r.BytesRead > 8<<20+1 {
		t.Fatalf("%+v", r)
	}
}

func TestAStoppedSiteKeepsWhatItFound(t *testing.T) {
	shell := []byte(`<?php eval(base64_decode($_POST["x"])); ?>`)
	m := fstest.MapFS{
		"var/www/vhosts/a.test/httpdocs/a.php": {Data: shell},
		"var/www/vhosts/a.test/httpdocs/b.php": {Data: make([]byte, 5)},
		"var/www/vhosts/b.test/httpdocs/c.php": {Data: []byte("<?php echo 1;")},
	}
	l := DefaultLimits
	l.MaxBytes = int64(len(shell)) + 2 // passed after both files of a.test, in any order
	r := Sites(context.Background(), m, now, l)
	if r.Status != StatusTooLarge || site(r, "a.test").Suspicious != 1 || r.NotScanned != 1 || len(r.NotScannedSites) != 1 || r.NotScannedSites[0] != "a.test" ||
		site(r, "b.test").PHPFiles != 1 { // the next site is read all the same
		t.Fatalf("%+v", r)
	}
}

func TestPHPInImage(t *testing.T) {
	for name, c := range map[string]struct {
		data string
		want bool
	}{
		"full tag":             {"GIF89a\x00\xff<?php system($_GET['c']);", true},
		"upper case":           {"\xff\xd8<?PHP eval($x);", true},
		"shortest shell":       {"\xff\xd8\x00<?=`$_GET[0]`?>", true},
		"short tag, function":  {"PNG<?= system('id') ?>", true},
		"short tag, include":   {"\xff<?=include\"x.png\"?>", true},
		"by chance":            {"\xff\xd8<?=\x8f\x01\xe3 data", false},
		"chance, then a shell": {"<?=\x00\x01<?=`$_GET[0]`?>", true},
		"chance, some text":    {"<?=abcdefghijklmnop\x00", false},
		"XMP metadata":         {"<?xpacket begin='' id='W5M0MpCehiHzreSzNTczkc9d'?>", false},
	} {
		if got := PHPInImage([]byte(c.data)); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	// What a site full of photos looks like: nothing must be reported.
	r := rand.New(rand.NewPCG(1, 2))
	photo := make([]byte, 256<<10)
	old := 0
	for range 1000 {
		for i := 0; i+8 <= len(photo); i += 8 {
			binary.LittleEndian.PutUint64(photo[i:], r.Uint64())
		}
		if bytes.Contains(photo, []byte("<?=")) {
			old++
		}
		if PHPInImage(photo) {
			t.Fatal("random data taken for PHP")
		}
	}
	if old == 0 {
		t.Error("the sample must hold the short tag by chance")
	}
}

func TestOnlyCommentsAreHarmless(t *testing.T) {
	for code, want := range map[string]bool{
		"<?php // Silence is golden.":                   true,
		"<?php\n# nothing\n/* a */ /* b */\n?>\n":       true,
		"<?php /* a ?> b */":                            true,
		"<?php":                                         true,
		"<?php /**/ system($_GET[1]); /**/":             false,
		"<?php // x\rsystem($_GET[1]);":                 false,
		"<?php // x ?><?php system($_GET[1]);":          false,
		"<?php #[A] function f() {}":                    false,
		"<?php /* never closed":                         false,
		"<?php /**/ ?> text":                            false,
		"GIF89a <?php // x":                             false,
		"<?php exit; ?> data kept by a security plugin": true,
		"<?php exit; ?> data <?php system($_GET[1]);":   false,
	} {
		if got := harmless([]byte(code)); got != want {
			t.Errorf("%q: %v, want %v", code, got, want)
		}
	}
}

func TestABlobNextToADecodingCall(t *testing.T) {
	blob := strings.Repeat("QUJD", 250)
	for code, want := range map[string]bool{
		"$x = gzinflate('" + blob + "');":               true,
		"$x = '" + blob + "'; EVAL ($x);":               true,
		"$x = '" + blob + "';\n$y = base64_decode($z);": false,
		"$x = base64_decode('" + blob[:996] + "');":     false,
		"$x = '" + blob + "'; my_base64_decode_x($x);":  false,
		"$x = base64_decode\n\n('" + blob + "');":       true, // the parenthesis on another line
		"$x = '" + blob + "'; eval\n($x);\n$y = 1;":     true,
		"eval($a);\n$x = '" + blob + "';\neval($b);":    false,
	} {
		if got := decodedBlob([]byte(code)); got != want {
			t.Errorf("%.40q: %v, want %v", code, got, want)
		}
	}
	// 2 MB made to be slow for a regular expression: read at once.
	start := time.Now()
	hostile := []byte(strings.Repeat("eval("+blob[:999], 2000))
	Suspicious(hostile)
	if took := time.Since(start); took > 20*time.Second { // a second at most, ten times more with the race detector
		t.Errorf("took %s", took)
	}
}

func TestALargeImageIsSaidToBeReadInPart(t *testing.T) {
	m := fstest.MapFS{"var/www/vhosts/x.test/httpdocs/a.jpg": {Data: make([]byte, 9<<20)}}
	if s := site(Sites(context.Background(), m, now, DefaultLimits), "x.test"); s.ImagesInPart != 1 || s.SkippedLarge != 0 {
		t.Fatalf("%+v", s)
	}
}

// slowFS answers slowly under one folder.
type slowFS struct {
	fstest.MapFS
	slow string
}

func (f slowFS) Open(name string) (fs.File, error) {
	if strings.HasPrefix(name, f.slow) {
		time.Sleep(15 * time.Millisecond)
	}
	return f.MapFS.Open(name)
}

func TestASlowSiteDoesNotTakeTheTimeOfTheOthers(t *testing.T) {
	defer func(d time.Duration) { minShare = d }(minShare)
	minShare = 0
	m := fstest.MapFS{}
	for i := range 1000 {
		m["var/www/vhosts/a.test/httpdocs/"+strings.Repeat("x", i%7+1)+string(rune('a'+i%26))+strings.Repeat("y", i/26)+".php"] = file("<?php echo 1;", day)
	}
	for _, s := range []string{"b.test", "c.test", "d.test"} {
		m["var/www/vhosts/"+s+"/httpdocs/x.php"] = file(shellPost, day)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()
	r := Sites(ctx, slowFS{m, "var/www/vhosts/a.test"}, now, DefaultLimits)
	if r.Status != StatusTimeout || r.NotScanned != 1 || r.NotScannedSites[0] != "a.test" {
		t.Fatalf("status %s, not scanned %v", r.Status, r.NotScannedSites)
	}
	for _, s := range []string{"b.test", "c.test", "d.test"} {
		if site(r, s).Suspicious != 1 {
			t.Errorf("%s was not read", s)
		}
	}
}

// onceFS opens one file quickly the first time only.
type onceFS struct {
	slowFS
	file string
	seen *atomic.Bool
}

func (f onceFS) Open(name string) (fs.File, error) {
	if name == f.file && f.seen.Swap(true) {
		time.Sleep(time.Second)
	}
	return f.slowFS.Open(name)
}

func TestTheSecondReadingLosesNothingOfTheFirst(t *testing.T) {
	defer func(d time.Duration) { minShare = d }(minShare)
	minShare = 0
	m := fstest.MapFS{"var/www/vhosts/a.test/httpdocs/0.php": file(shellPost, day), "var/www/vhosts/b.test/httpdocs/x.php": file("<?php echo 1;", day)}
	for i := range 1000 {
		m[fmt.Sprintf("var/www/vhosts/a.test/httpdocs/x%04d.php", i)] = file("<?php echo 1;", day)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	r := Sites(ctx, onceFS{slowFS{m, "var/www/vhosts/a.test/httpdocs/x"}, "var/www/vhosts/a.test/httpdocs/0.php", new(atomic.Bool)}, now, DefaultLimits)
	if r.NotScanned != 1 || site(r, "a.test").Suspicious != 1 {
		t.Fatalf("not scanned %v, %+v", r.NotScannedSites, r.Sites)
	}
}

func TestCodeInTheMiddleOfAPhotoIsFound(t *testing.T) {
	photo := make([]byte, 3<<20)
	copy(photo[len(photo)/2:], "<?php system($_GET[1]); ?>")
	m := fstest.MapFS{"var/www/vhosts/x.test/httpdocs/a.jpg": {Data: photo}}
	if s := site(Sites(context.Background(), m, now, DefaultLimits), "x.test"); s.ImagesWithPHP != 1 || s.ImagesInPart != 0 {
		t.Fatalf("%+v", s)
	}
}

func TestAPackageFolderInsideUploadsIsStillUploads(t *testing.T) {
	for p, want := range map[string]bool{
		"httpdocs/uploads/vendor/x.php":           true,
		"httpdocs/images/node_modules/x.php":      true,
		"httpdocs/vendor/pkg/images/x.php":        false,
		"httpdocs/node_modules/pkg/css/index.php": false,
	} {
		if InStaticDir(p) != want {
			t.Errorf("%s: want %v", p, want)
		}
	}
}

func TestALinkThatHidesFilesIsSaid(t *testing.T) {
	const web = "var/www/vhosts/x.test/httpdocs/"
	link := func(to string, uid uint32) *fstest.MapFile {
		return &fstest.MapFile{Mode: fs.ModeSymlink | 0o777, Data: []byte(to), Sys: &syscall.Stat_t{Uid: uid}}
	}
	for name, c := range map[string]struct {
		link *fstest.MapFile
		at   string
		want int
	}{
		"PHP outside the site":         {link("../../../../../srv/x.php", 1000), "a.php", 1},
		"a folder outside the site":    {link("../../../../../srv", 1000), "a", 1},
		"PHP under another extension":  {link("notes.txt", 1000), "a.php", 1},
		"PHP read at its own place":    {link("index.php", 1000), "a.php", 0},
		"a folder of the site":         {link("sub", 1000), "a", 0},
		"a link of the administrator":  {link("../../../../../srv", 0), "a", 0},
		"a folder of another site":     {link("../../y.test/httpdocs", 1000), "a", 0},
		"the programs of the panel":    {link("../../../../../opt/plesk/node", 1000), "a", 0},
		"a folder anyone may write in": {link("../../../../../opt/open", 1000), "a", 1},
		"an image outside of the site": {link("../../../../../srv/x.png", 1000), "a.png", 0},
	} {
		m := fstest.MapFS{web + "index.php": {}, web + "notes.txt": {}, web + "sub/b.txt": {}, "srv/x.php": {}, "srv/x.png": {}, "var/www/vhosts/y.test/httpdocs/z": {},
			"opt/plesk/node": {Mode: fs.ModeDir | 0o755, Sys: &syscall.Stat_t{}}, "opt/open": {Mode: fs.ModeDir | 0o777, Sys: &syscall.Stat_t{}}, web + c.at: c.link}
		if s := site(Sites(context.Background(), m, now, DefaultLimits), "x.test"); s.Unreadable != c.want {
			t.Errorf("%s: %+v", name, s)
		}
	}
}
