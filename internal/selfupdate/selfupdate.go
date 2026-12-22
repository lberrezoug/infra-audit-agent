// Package selfupdate replaces the binary of a permanent agent with a newer
// published release (SEC-3). The platform only names a version: the agent
// builds the GitHub addresses itself, checks the signature of the release's
// SHA256SUMS with the release key built into this binary, then the checksum
// of the downloaded binary. An older or equal version is never installed.
package selfupdate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Addresses of the published releases and of their signatures.
const (
	ReleaseURL   = "https://github.com/lberrezoug/infra-audit-agent/releases/download"
	SignatureURL = "https://raw.githubusercontent.com/lberrezoug/infra-audit-agent/main/signatures"
	Asset        = "infra-audit-agent-linux-amd64"
	maxBinary    = 64 << 20
)

// releaseKey is the public Ed25519 release key (docs/release-key.pub.pem).
var releaseKey = ed25519.PublicKey(mustDecode("Cl0vPritBKBq/gIprkOezL+yhHEjXWB5XUiphJt+ae4="))

func mustDecode(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		panic("bad release key")
	}
	return b
}

var versionRe = regexp.MustCompile(`^(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})$`)

// parse reads X.Y.Z, ignoring a suffix of a development build (1.6.0-lab).
func parse(v string) ([3]int, bool) {
	var out [3]int
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	m := versionRe.FindStringSubmatch(v)
	if m == nil {
		return out, false
	}
	for i := range out {
		out[i], _ = strconv.Atoi(m[i+1])
	}
	return out, true
}

// Valid says whether the platform named a plain release version.
func Valid(v string) bool { return versionRe.MatchString(v) }

// Newer says whether candidate is a later release than current.
func Newer(candidate, current string) bool {
	c, ok := parse(candidate)
	if !ok || !Valid(candidate) {
		return false
	}
	cur, ok := parse(current)
	if !ok {
		return false // a build without a version is never replaced
	}
	for i := range c {
		if c[i] != cur[i] {
			return c[i] > cur[i]
		}
	}
	return false
}

// Getter downloads at most max bytes from an address.
type Getter func(ctx context.Context, url string, max int64) ([]byte, error)

// HTTPGet follows redirects to HTTPS addresses only (GitHub serves release
// files from another host); integrity comes from the signature, not the host.
func HTTPGet(ctx context.Context, url string, max int64) ([]byte, error) {
	client := &http.Client{Timeout: 5 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || len(via) > 5 {
			return errors.New("redirect refused")
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s: larger than %d bytes", url, max)
	}
	return b, nil
}

// Verify checks the signature of SHA256SUMS for this version and returns the
// checksum of the binary it lists.
func Verify(version string, sums, sig []byte, key ed25519.PublicKey) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || len(raw) != ed25519.SignatureSize {
		return "", errors.New("signature not readable")
	}
	// The version is signed too: an old SHA256SUMS cannot pass for a new version.
	msg := append([]byte("infra-audit-agent v"+version+"\n"), sums...)
	if !ed25519.Verify(key, msg, raw) {
		return "", errors.New("bad signature of SHA256SUMS")
	}
	for _, line := range strings.Split(string(sums), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[1] == Asset && len(f[0]) == 64 {
			if _, err := hex.DecodeString(f[0]); err == nil {
				return f[0], nil
			}
		}
	}
	return "", errors.New("SHA256SUMS does not list the binary")
}

// Update downloads the release, checks it and replaces dest atomically.
func Update(ctx context.Context, get Getter, version, current, dest string) error {
	return update(ctx, get, version, current, dest, releaseKey)
}

func update(ctx context.Context, get Getter, version, current, dest string, key ed25519.PublicKey) error {
	if !Newer(version, current) {
		return fmt.Errorf("version %q is not newer than %s: refused", version, current)
	}
	base := ReleaseURL + "/v" + version + "/"
	sums, err := get(ctx, base+"SHA256SUMS", 4096)
	if err != nil {
		return err
	}
	sig, err := get(ctx, SignatureURL+"/v"+version+"/SHA256SUMS.sig", 1024)
	if err != nil {
		return err
	}
	want, err := Verify(version, sums, sig, key)
	if err != nil {
		return err
	}
	bin, err := get(ctx, base+Asset, maxBinary)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(bin)
	if hex.EncodeToString(sum[:]) != want {
		return errors.New("the downloaded binary does not match its signed checksum")
	}
	if !bytes.HasPrefix(bin, []byte("\x7fELF")) {
		return errors.New("the downloaded file is not a program")
	}
	f, err := os.CreateTemp(filepath.Dir(dest), ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(bin); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(0o755); err != nil { // #nosec G302 -- a program, like the one it replaces
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dest)
}
