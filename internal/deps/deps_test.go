package deps

import (
	"encoding/json"
	"io/fs"
	"os"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"
)

func TestComposerLabLock(t *testing.T) {
	lock, err := os.ReadFile("../../testdata/deps/lab-composer.lock")
	if err != nil {
		t.Fatal(err)
	}
	r := Composer(lock, []byte(`{"packages":[],"dev":false}`))
	if r.Status != StatusOK || r.Ecosystem != "Packagist" {
		t.Fatalf("status %s eco %s", r.Status, r.Ecosystem)
	}
	if len(r.Packages) != 112 || r.Private != 0 || r.Invalid != 0 {
		t.Fatalf("packages %d private %d invalid %d", len(r.Packages), r.Private, r.Invalid)
	}
	dev := 0
	for _, p := range r.Packages {
		if p.Dev {
			dev++
		}
	}
	if dev != 35 {
		t.Errorf("dev = %d, want 35", dev)
	}
	if r.DevInstalled == nil || *r.DevInstalled {
		t.Errorf("dev_installed = %v, want false", r.DevInstalled)
	}
}

func TestComposerPrivateAndTrappedNames(t *testing.T) {
	lock := `{"packages":[
	 {"name":"acme/secret-billing","version":"1.0.0","notification-url":"https://repo.acme.example/downloads/"},
	 {"name":"acme/no-notify","version":"1.0.0"},
	 {"name":"evil/10.1.2.3","version":"1.0.0","notification-url":"https://packagist.org/downloads/"},
	 {"name":"a@b.example/x","version":"1.0.0","notification-url":"https://packagist.org/downloads/"},
	 {"name":"good/pkg","version":"dev-feature/client-x","notification-url":"https://packagist.org/downloads/"},
	 {"name":"guzzlehttp/guzzle","version":"7.4.0","notification-url":"https://packagist.org/downloads/"}
	],"packages-dev":[]}`
	r := Composer([]byte(lock), nil)
	// A name the privacy filter would refuse (an address) is counted as private.
	if r.Private != 3 || r.Invalid != 2 || len(r.Packages) != 1 {
		t.Fatalf("private %d invalid %d packages %v", r.Private, r.Invalid, r.Packages)
	}
	b, _ := json.Marshal(r.Facts())
	for _, bad := range []string{"acme", "a@b", "client-x", "10.1.2.3"} {
		if strings.Contains(string(b), bad) {
			t.Errorf("%q leaked: %s", bad, b)
		}
	}
	if r.DevInstalled != nil {
		t.Error("dev_installed must be unknown without installed.json")
	}
	if _, ok := r.Facts()["dev_installed"]; ok {
		t.Error("dev_installed must be absent when unknown")
	}
}

func TestComposerInvalidAndTooMany(t *testing.T) {
	for _, lock := range []string{`not json`, `{}`, `{"packages":"x"}`} {
		if r := Composer([]byte(lock), nil); r.Status != StatusInvalid {
			t.Errorf("%s: status %s", lock, r.Status)
		}
	}
	var sb strings.Builder
	sb.WriteString(`{"packages":[`)
	for i := 0; i <= MaxPackages; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		sb.WriteString(`{"name":"a/b","version":"1.0.0"}`)
	}
	sb.WriteString(`]}`)
	r := Composer([]byte(sb.String()), nil)
	if r.Status != StatusTooLarge {
		t.Fatalf("status %s", r.Status)
	}
	if _, ok := r.Facts()["packages"]; ok {
		t.Error("no list when the bound is reached")
	}
}

const labNPM = `{"name":"labnode","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{
 "":{"name":"labnode","version":"1.0.0","dependencies":{"lodash":"4.17.15"}},
 "node_modules/lodash":{"version":"4.17.15","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz","license":"MIT"}}}`

func TestNPMLabLock(t *testing.T) {
	r := NPM([]byte(labNPM), func(string) bool { return true })
	if r.Status != StatusOK || r.Ecosystem != "npm" || len(r.Packages) != 1 {
		t.Fatalf("%+v", r)
	}
	if p := r.Packages[0]; p.Name != "lodash" || p.Version != "4.17.15" || p.Dev {
		t.Errorf("package %+v", p)
	}
	if r.DevInstalled != nil {
		t.Error("no dev package: dev_installed unknown")
	}
}

func TestNPMNestedScopedPrivateAndDev(t *testing.T) {
	lock := `{"lockfileVersion":2,"packages":{
	 "":{"name":"app"},
	 "node_modules/@babel/core":{"version":"7.0.0","resolved":"https://registry.npmjs.org/@babel/core/-/core-7.0.0.tgz"},
	 "node_modules/a/node_modules/qs":{"version":"6.5.0","resolved":"https://registry.npmjs.org/qs/-/qs-6.5.0.tgz"},
	 "node_modules/jest":{"version":"29.0.0","resolved":"https://registry.npmjs.org/jest/-/jest-29.0.0.tgz","dev":true},
	 "node_modules/acme-internal":{"version":"1.0.0","resolved":"https://npm.acme.example/acme-internal-1.0.0.tgz"},
	 "node_modules/ws-link":{"resolved":"packages/ws","link":true},
	 "packages/ws":{"version":"1.0.0"},
	 "node_modules/bundled":{"version":"1.0.0","inBundle":true}}}`
	r := NPM([]byte(lock), func(p string) bool { return p != "node_modules/jest" })
	names := map[string]Package{}
	for _, p := range r.Packages {
		names[p.Name] = p
	}
	if len(names) != 3 || !names["jest"].Dev || names["qs"].Version != "6.5.0" || names[HashName("@babel/core")].Version != "7.0.0" {
		t.Fatalf("packages %v", r.Packages)
	}
	if r.Private != 4 {
		t.Errorf("private %d, want 4", r.Private)
	}
	b, _ := json.Marshal(r.Facts())
	if strings.Contains(string(b), "babel") {
		t.Errorf("scoped name in clear: %s", b)
	}
	if r.DevInstalled == nil || *r.DevInstalled {
		t.Errorf("dev_installed %v, want false", r.DevInstalled)
	}
}

func TestNPMVersion1(t *testing.T) {
	lock := `{"lockfileVersion":1,"dependencies":{
	 "express":{"version":"4.16.0","resolved":"https://registry.npmjs.org/express/-/express-4.16.0.tgz",
	  "dependencies":{"qs":{"version":"6.5.1","resolved":"https://registry.npmjs.org/qs/-/qs-6.5.1.tgz"}}},
	 "mocha":{"version":"5.0.0","resolved":"https://registry.npmjs.org/mocha/-/mocha-5.0.0.tgz","dev":true}}}`
	r := NPM([]byte(lock), func(p string) bool { return p == "node_modules/mocha" })
	if r.Status != StatusOK || len(r.Packages) != 3 {
		t.Fatalf("%+v", r)
	}
	if r.DevInstalled == nil || !*r.DevInstalled {
		t.Error("mocha is installed")
	}
}

func TestNPMInvalid(t *testing.T) {
	for _, lock := range []string{`[]`, `{"lockfileVersion":3}`, `{"lockfileVersion":1}`, `x`} {
		if r := NPM([]byte(lock), nil); r.Status != StatusInvalid {
			t.Errorf("%s: %s", lock, r.Status)
		}
	}
}

func TestReadersRefuseLinksAndReportMissing(t *testing.T) {
	m := fstest.MapFS{
		"app/composer.lock":        {Data: []byte("/etc/shadow"), Mode: fs.ModeSymlink},
		"node/package-lock.json":   {Data: []byte(labNPM)},
		"node/node_modules/lodash": {Mode: fs.ModeDir},
	}
	if r := ReadComposer(m, "app"); r.Status != StatusUnreadable {
		t.Errorf("symlinked lock: %s", r.Status)
	}
	if r := ReadComposer(m, "none"); r.Status != StatusMissing {
		t.Errorf("missing lock: %s", r.Status)
	}
	if r := ReadNPM(m, "node"); r.Status != StatusOK || len(r.Packages) != 1 {
		t.Errorf("npm: %+v", r)
	}
	big := fstest.MapFS{"app/composer.lock": {Data: make([]byte, MaxLockBytes+1)}}
	if r := ReadComposer(big, "app"); r.Status != StatusTooLarge {
		t.Errorf("big lock: %s", r.Status)
	}
}

func TestDuplicateKeepsProduction(t *testing.T) {
	lock := `{"packages":[{"name":"a/b","version":"1.0.0","notification-url":"https://packagist.org/downloads/"}],
	 "packages-dev":[{"name":"a/b","version":"1.0.0","notification-url":"https://packagist.org/downloads/"}]}`
	r := Composer([]byte(lock), nil)
	if len(r.Packages) != 1 || r.Packages[0].Dev {
		t.Fatalf("%v", r.Packages)
	}
}

func TestNPMAliasTraversalAndDevOptional(t *testing.T) {
	lock := `{"lockfileVersion":3,"packages":{
	 "node_modules/my-alias":{"name":"lodash","version":"4.17.15","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"},
	 "node_modules/../../../etc":{"version":"1.0.0","resolved":"https://registry.npmjs.org/x/-/x-1.0.0.tgz","dev":true},
	 "node_modules/fsevents":{"version":"2.3.2","resolved":"https://registry.npmjs.org/fsevents/-/fsevents-2.3.2.tgz","devOptional":true}}}`
	var asked []string
	r := NPM([]byte(lock), func(p string) bool { asked = append(asked, p); return false })
	names := map[string]Package{}
	for _, p := range r.Packages {
		names[p.Name] = p
	}
	if _, ok := names["lodash"]; !ok || len(names) != 2 || !names["fsevents"].Dev {
		t.Fatalf("packages %v", r.Packages)
	}
	if r.Invalid != 1 {
		t.Errorf("invalid %d", r.Invalid)
	}
	for _, a := range asked {
		if strings.Contains(a, "..") {
			t.Errorf("looked outside the application: %s", a)
		}
	}
}

func TestNamesAndVersionsThePrivacyFilterRefusesAreNotListed(t *testing.T) {
	const reg = "https://registry.npmjs.org/x/-/x-1.0.0.tgz"
	lock := `{"lockfileVersion":3,"packages":{"":{},
	 "node_modules/10.0.0.1":{"version":"1.0.0","resolved":"` + reg + `"},
	 "node_modules/host-10-0-0-1":{"version":"1.0.0","resolved":"` + reg + `"},
	 "node_modules/odd-version":{"version":"x10.0.0.1","resolved":"` + reg + `"},
	 "node_modules/lodash":{"version":"4.17.21","resolved":"` + reg + `"}}}`
	r := NPM([]byte(lock), nil)
	if r.Private != 2 || r.Invalid != 1 || len(r.Packages) != 1 || r.Packages[0].Name != "lodash" {
		t.Fatalf("private %d invalid %d packages %v", r.Private, r.Invalid, r.Packages)
	}
}

func TestNPMDeeplyNestedLockIsBounded(t *testing.T) {
	// A hosted site controls this file: parsing the same big tail again at
	// every level would cost 64 times its size in memory.
	const levels = 60
	pad := strings.Repeat("x", 2<<20)
	lock := `{"lockfileVersion":1,"dependencies":` + strings.Repeat(`{"a":{"version":"1.0.0","dependencies":`, levels) +
		`{"b":{"version":"1.0.0","pad":"` + pad + `"}}` + strings.Repeat(`}}`, levels) + `}`
	if r := NPM([]byte(lock), nil); r.Status != StatusTooLarge {
		t.Fatalf("status %s", r.Status)
	}
}

func TestALockFileOfEmptyEntriesIsNotKeptInMemory(t *testing.T) {
	var before, after runtime.MemStats
	empty := strings.Repeat("{},", 4_000_000) + "{}"
	many := "\"a\":{}" + strings.Repeat(",\"b\":{}", 1_500_000)
	runtime.GC()
	runtime.ReadMemStats(&before)
	if r := Composer([]byte(`{"packages":[`+empty+`]}`), nil); r.Status != StatusTooLarge {
		t.Errorf("composer: %s", r.Status)
	}
	if r := NPM([]byte(`{"lockfileVersion":3,"packages":{`+many+`}}`), nil); r.Status != StatusTooLarge {
		t.Errorf("npm: %s", r.Status)
	}
	runtime.ReadMemStats(&after)
	if used := (after.TotalAlloc - before.TotalAlloc) >> 20; used > 150 {
		t.Errorf("%d MB allocated", used)
	}
	for _, lock := range []string{`{"lockfileVersion":3,"packages":null}`, `{"lockfileVersion":1,"dependencies":null}`, `null`} {
		if r := NPM([]byte(lock), nil); r.Status != StatusInvalid {
			t.Errorf("%s: %s", lock, r.Status)
		}
	}
	if r := NPM([]byte(`{"lockfileVersion":3,"packages":{}}`), nil); r.Status != StatusOK {
		t.Errorf("empty: %s", r.Status)
	}
	if r := Composer([]byte(`{"packages":[],"packages-dev":null}`), nil); r.Status != StatusOK {
		t.Errorf("empty: %s", r.Status)
	}
	if r := Composer([]byte(`{"packages":null}`), nil); r.Status != StatusInvalid {
		t.Errorf("null: %s", r.Status)
	}
}
