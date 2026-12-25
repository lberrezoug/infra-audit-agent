// Package deps lists the public packages an application depends on, from its
// lock file: name and version only. Packages that do not come from the public
// registry are counted, never named, since their name could identify the
// customer; scoped npm names are sent as a digest (see HashName). Matching against vulnerability data happens on the platform.
package deps

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"

	"agent/internal/privacy"
	"agent/internal/safefs"
)

const (
	// MaxLockBytes bounds the lock files read.
	MaxLockBytes = 16 << 20
	// MaxPackages bounds the packages listed for one application.
	MaxPackages = 5000

	packagistNotify = "https://packagist.org/downloads/"
	npmRegistry     = "https://registry.npmjs.org/"
	maxDepth        = 64
	// maxNestedBytes bounds the total size of the nested parts parsed again at
	// each level of a version 1 package-lock.json, so a hostile file cannot use
	// many times its own size in memory.
	maxNestedBytes = 2 * MaxLockBytes
)

// Statuses of a Result.
const (
	StatusOK         = "ok"
	StatusMissing    = "missing"
	StatusTooLarge   = "too_large"
	StatusInvalid    = "invalid"
	StatusUnreadable = "unreadable"
)

var (
	// Composer package name, from the composer.json schema.
	composerNameRe = regexp.MustCompile(`^[a-z0-9]([_.-]?[a-z0-9]+)*/[a-z0-9](([_.]|-{1,2})?[a-z0-9]+)*$`)
	// npm package name rules (lower case, URL-safe, optional scope).
	npmNameRe = regexp.MustCompile(`^(@[a-z0-9-~][a-z0-9-._~]*/)?[a-z0-9-~][a-z0-9-._~]*$`)
	versionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_~-]{0,63}$`)
)

// Package is one dependency.
type Package struct {
	Name    string
	Version string
	Dev     bool
}

// Result is what one lock file tells.
type Result struct {
	Status       string
	Ecosystem    string // OSV ecosystem name: "Packagist" or "npm"
	Packages     []Package
	Private      int   // packages not from the public registry (not named)
	Invalid      int   // entries whose name or version has an unexpected form
	DevInstalled *bool // development packages present on disk; nil if unknown
}

// Facts is the JSON form of the result.
func (r Result) Facts() map[string]any {
	f := map[string]any{"status": r.Status, "ecosystem": r.Ecosystem}
	if r.Status != StatusOK {
		return f
	}
	pkgs := make([]any, 0, len(r.Packages))
	for _, p := range r.Packages {
		pkgs = append(pkgs, map[string]any{"name": p.Name, "version": p.Version, "dev": p.Dev})
	}
	f["packages"], f["private"], f["invalid"] = pkgs, r.Private, r.Invalid
	if r.DevInstalled != nil {
		f["dev_installed"] = *r.DevInstalled
	}
	return f
}

func failed(eco, status string) Result { return Result{Status: status, Ecosystem: eco} }

func readStatus(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return StatusMissing
	case errors.Is(err, safefs.ErrTooLarge):
		return StatusTooLarge
	default:
		return StatusUnreadable
	}
}

// ReadComposer reads composer.lock (and vendor/composer/installed.json when
// present) in dir, without following links.
func ReadComposer(fsys fs.FS, dir string) Result {
	lock, err := safefs.ReadFile(fsys, path.Join(dir, "composer.lock"), MaxLockBytes)
	if err != nil {
		return failed("Packagist", readStatus(err))
	}
	installed, _ := safefs.ReadFile(fsys, path.Join(dir, "vendor/composer/installed.json"), MaxLockBytes)
	return Composer(lock, installed)
}

// Composer parses a composer.lock; installed (may be nil) is
// vendor/composer/installed.json, which says whether development packages
// were installed.
func Composer(lock, installed []byte) Result {
	const eco = "Packagist"
	type entry struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		Notify  string `json:"notification-url"`
	}
	var packages, packagesDev []entry
	count := 0
	list := func(into *[]entry) func(*json.Decoder) error {
		return func(dec *json.Decoder) error {
			*into = []entry{}
			err := eachItem(dec, '[', func(string) error {
				if count++; count > MaxPackages {
					return errTooMany
				}
				var e entry
				if err := dec.Decode(&e); err != nil {
					return err
				}
				*into = append(*into, e)
				return nil
			})
			if errors.Is(err, errNull) {
				*into = nil
				return nil
			}
			return err
		}
	}
	err := topLevel(lock, map[string]func(*json.Decoder) error{
		"packages":     list(&packages),
		"packages-dev": list(&packagesDev),
	})
	switch {
	case errors.Is(err, errTooMany):
		return failed(eco, StatusTooLarge)
	case err != nil || packages == nil:
		return failed(eco, StatusInvalid)
	}
	c := newCollector(eco)
	for _, group := range []struct {
		list []entry
		dev  bool
	}{{packages, false}, {packagesDev, true}} {
		for _, e := range group.list {
			if e.Notify != packagistNotify {
				c.r.Private++
				continue
			}
			c.add(composerNameRe, e.Name, e.Version, group.dev)
		}
	}
	var inst struct {
		Dev *bool `json:"dev"`
	}
	if installed != nil && json.Unmarshal(installed, &inst) == nil && inst.Dev != nil {
		c.r.DevInstalled = inst.Dev
	}
	return c.result()
}

// ReadNPM reads package-lock.json in dir, without following links.
func ReadNPM(fsys fs.FS, dir string) Result {
	lock, err := safefs.ReadFile(fsys, path.Join(dir, "package-lock.json"), MaxLockBytes)
	if err != nil {
		return failed("npm", readStatus(err))
	}
	return NPM(lock, func(p string) bool { return safefs.IsRealDir(fsys, path.Join(dir, p)) })
}

type npmEntry struct {
	Name         string          `json:"name"` // real package behind an alias (v2, v3)
	Version      string          `json:"version"`
	Resolved     string          `json:"resolved"`
	Dev          bool            `json:"dev"`
	DevOptional  bool            `json:"devOptional"`
	Link         bool            `json:"link"`
	Dependencies json.RawMessage `json:"dependencies"` // nested entries in lockfile v1 only
}

// NPM parses a package-lock.json (versions 1 to 3). installed tells whether a
// directory such as "node_modules/x" exists next to the lock file.
func NPM(lock []byte, installed func(string) bool) Result {
	const eco = "npm"
	var l struct {
		Version                int
		Packages, Dependencies map[string]npmEntry
	}
	err := topLevel(lock, map[string]func(*json.Decoder) error{
		"lockfileVersion": func(dec *json.Decoder) error { return dec.Decode(&l.Version) },
		"packages":        func(dec *json.Decoder) (err error) { l.Packages, err = npmEntries(dec); return err },
		"dependencies":    func(dec *json.Decoder) (err error) { l.Dependencies, err = npmEntries(dec); return err },
	})
	switch {
	case errors.Is(err, errTooMany):
		return failed(eco, StatusTooLarge)
	case err != nil:
		return failed(eco, StatusInvalid)
	}
	c := newCollector(eco)
	var devSeen, devPresent, tooLarge bool
	visit := func(name, dir string, e npmEntry) {
		if c.count++; c.count > MaxPackages {
			return
		}
		if strings.Contains(dir, "..") || strings.Contains(name, "..") {
			c.r.Invalid++ // never look outside the application folder
			return
		}
		if e.Link || !strings.HasPrefix(e.Resolved, npmRegistry) {
			c.r.Private++
			return
		}
		if e.Name != "" {
			name = e.Name // "node_modules/<alias>" installs the package e.Name
		}
		dev := e.Dev || e.DevOptional
		if dev {
			devSeen = true
			if installed != nil && installed(dir) {
				devPresent = true
			}
		}
		c.add(npmNameRe, name, e.Version, dev)
	}
	switch {
	case l.Version >= 2 && l.Packages != nil:
		for key, e := range l.Packages {
			if key == "" {
				continue // the application itself
			}
			i := strings.LastIndex(key, "node_modules/")
			if i < 0 {
				c.count++
				c.r.Private++ // workspace folder
				continue
			}
			visit(key[i+len("node_modules/"):], key, e)
		}
	case l.Version == 1 && l.Dependencies != nil:
		nested := 0
		var walk func(map[string]npmEntry, string, int)
		walk = func(m map[string]npmEntry, parent string, depth int) {
			if depth > maxDepth {
				c.r.Invalid++
				return
			}
			for name, e := range m {
				dir := path.Join(parent, "node_modules", name)
				visit(name, dir, e)
				if len(e.Dependencies) > 0 {
					if nested += len(e.Dependencies); nested > maxNestedBytes || c.count > MaxPackages {
						tooLarge = true
						return
					}
					sub, err := npmEntries(json.NewDecoder(bytes.NewReader(e.Dependencies)))
					if errors.Is(err, errTooMany) {
						tooLarge = true
						return
					}
					if err != nil {
						c.r.Invalid++
						continue
					}
					walk(sub, dir, depth+1)
				}
			}
		}
		walk(l.Dependencies, "", 0)
	default:
		return failed(eco, StatusInvalid)
	}
	if tooLarge || c.count > MaxPackages {
		return failed(eco, StatusTooLarge)
	}
	if devSeen && installed != nil {
		c.r.DevInstalled = &devPresent
	}
	return c.result()
}

// errTooMany stops the reading of a list as soon as it passes MaxPackages: a
// lock file of 16 MB can hold millions of empty entries.
var errTooMany = errors.New("too many packages")

// topLevel reads the object of a lock file, handing the value of each known key
// to its reader; the others are skipped.
func topLevel(b []byte, read map[string]func(*json.Decoder) error) error {
	if !json.Valid(b) {
		return errors.New("not JSON")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	return eachItem(dec, '{', func(key string) error {
		if fn := read[key]; fn != nil {
			return fn(dec)
		}
		var skipped json.RawMessage
		return dec.Decode(&skipped)
	})
}

// errNull: the value is null where an object or a list is expected.
var errNull = errors.New("null")

// eachItem goes through an object or a list; fn reads the
// value from the decoder. key is empty in a list.
func eachItem(dec *json.Decoder, open json.Delim, fn func(key string) error) error {
	start, err := dec.Token()
	if err != nil {
		return err
	}
	if start == nil {
		return errNull
	}
	if start != open {
		return errors.New("unexpected type")
	}
	for dec.More() {
		key := ""
		if open == '{' {
			t, err := dec.Token()
			if err != nil {
				return err
			}
			key, _ = t.(string) // a key is always a string
		}
		if err := fn(key); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}

// npmEntries reads an object of packages; nil for null.
func npmEntries(dec *json.Decoder) (map[string]npmEntry, error) {
	out := map[string]npmEntry{}
	n := 0
	err := eachItem(dec, '{', func(key string) error {
		if n++; n > MaxPackages+1 { // the application itself is one of them
			return errTooMany
		}
		var e npmEntry
		if err := dec.Decode(&e); err != nil {
			return err
		}
		out[key] = e
		return nil
	})
	if errors.Is(err, errNull) {
		return nil, nil
	}
	return out, err
}

// HashName hides a scoped npm name (@scope/name): private packages of a paid
// organisation are served by the public registry too, so a scoped name may
// identify the customer. The platform compares it with the same digest of
// the public names it knows.
func HashName(name string) string {
	sum := sha256.Sum256([]byte(name))
	return "sha256:" + hex.EncodeToString(sum[:])
}

type collector struct {
	r     Result
	seen  map[Package]bool
	count int
}

func newCollector(eco string) *collector {
	return &collector{r: Result{Status: StatusOK, Ecosystem: eco, Packages: []Package{}}, seen: map[Package]bool{}}
}

// add keeps a package whose name and version have the expected form; the
// same package and version is listed once (production wins over dev).
func (c *collector) add(nameRe *regexp.Regexp, name, version string, dev bool) {
	if len(name) > 214 || !nameRe.MatchString(name) || !versionRe.MatchString(version) {
		c.r.Invalid++
		return
	}
	if c.r.Ecosystem == "npm" && strings.HasPrefix(name, "@") {
		name = HashName(name)
	}
	// A name the privacy filter would refuse (an address, for instance) is
	// customer data, not a public package: count it, never name it.
	if privacy.Leaks("name", name) {
		c.r.Private++
		return
	}
	if privacy.Leaks("version", version) {
		c.r.Invalid++
		return
	}
	p := Package{Name: name, Version: version}
	if c.seen[p] {
		if !dev {
			for i := range c.r.Packages {
				if c.r.Packages[i].Name == name && c.r.Packages[i].Version == version {
					c.r.Packages[i].Dev = false
				}
			}
		}
		return
	}
	c.seen[p] = true
	p.Dev = dev
	c.r.Packages = append(c.r.Packages, p)
}

func (c *collector) result() Result {
	sort.Slice(c.r.Packages, func(i, j int) bool {
		a, b := c.r.Packages[i], c.r.Packages[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Version < b.Version
	})
	return c.r
}
