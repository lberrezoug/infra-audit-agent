package selfupdate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNewer(t *testing.T) {
	cases := []struct {
		cand, cur string
		want      bool
	}{
		{"1.6.0", "1.5.0", true}, {"1.10.0", "1.9.3", true}, {"2.0.0", "1.99.99", true},
		{"1.5.0", "1.5.0", false}, {"1.4.9", "1.5.0", false}, {"1.6.0", "1.6.0-lab", false},
		{"1.6.1", "1.6.0-lab", true}, {"1.6.0-rc1", "1.5.0", false}, {"1.6", "1.5.0", false},
		{"1.6.0", "dev", false}, {"../1.6.0", "1.5.0", false}, {"01.6.0", "1.5.0", false},
	}
	for _, c := range cases {
		if got := Newer(c.cand, c.cur); got != c.want {
			t.Errorf("Newer(%q, %q) = %v", c.cand, c.cur, got)
		}
	}
}

// The real release key signed this file for v1.0.0 (platform test fixture).
func TestVerifyWithTheRealReleaseKey(t *testing.T) {
	sums := []byte(strings.Repeat("a", 64) + "  infra-audit-agent-linux-amd64\n")
	sig := []byte("izDB/zU5vysCI5083vQswlezqvf5qiAkz/ITxm8bm73wO3lMlRID4OTyi2BNoOaeAQG3ETYVIHgOPjZlnk+CBg==\n")
	if got, err := Verify("1.0.0", sums, sig, releaseKey); err != nil || got != strings.Repeat("a", 64) {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := Verify("1.0.1", sums, sig, releaseKey); err == nil {
		t.Fatal("signature of 1.0.0 accepted for 1.0.1")
	}
}

type fakeRelease struct {
	files map[string][]byte
}

func (f fakeRelease) get(_ context.Context, url string, max int64) ([]byte, error) {
	b, ok := f.files[url]
	if !ok {
		return nil, errors.New("404 " + url)
	}
	if int64(len(b)) > max {
		return nil, errors.New("too large")
	}
	return b, nil
}

func release(t *testing.T, version string, bin []byte) (fakeRelease, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sum := sha256.Sum256(bin)
	sums := []byte(hex.EncodeToString(sum[:]) + "  " + Asset + "\n")
	sig := ed25519.Sign(priv, append([]byte("infra-audit-agent v"+version+"\n"), sums...))
	base := ReleaseURL + "/v" + version + "/"
	return fakeRelease{files: map[string][]byte{
		base + "SHA256SUMS": sums, base + Asset: bin,
		SignatureURL + "/v" + version + "/SHA256SUMS.sig": []byte(base64.StdEncoding.EncodeToString(sig)),
	}}, pub, priv
}

func TestUpdateReplacesTheBinary(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "infra-audit-agent")
	_ = os.WriteFile(dest, []byte("old"), 0o755)
	bin := []byte("\x7fELF new agent")
	rel, pub, _ := release(t, "1.6.0", bin)
	if err := update(context.Background(), rel.get, "1.6.0", "1.5.0", dest, pub); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dest)
	info, _ := os.Stat(dest)
	if string(got) != string(bin) || info.Mode().Perm() != 0o755 {
		t.Fatalf("%q %v", got, info.Mode())
	}
}

func TestUpdateRefusals(t *testing.T) {
	bin := []byte("\x7fELF new agent")
	for name, tc := range map[string]func(fakeRelease, ed25519.PublicKey) (fakeRelease, ed25519.PublicKey, string, string){
		"older": func(r fakeRelease, k ed25519.PublicKey) (fakeRelease, ed25519.PublicKey, string, string) {
			return r, k, "1.6.0", "1.7.0"
		},
		"other key": func(r fakeRelease, _ ed25519.PublicKey) (fakeRelease, ed25519.PublicKey, string, string) {
			other, _, _ := ed25519.GenerateKey(rand.Reader)
			return r, other, "1.6.0", "1.5.0"
		},
		"altered binary": func(r fakeRelease, k ed25519.PublicKey) (fakeRelease, ed25519.PublicKey, string, string) {
			r.files[ReleaseURL+"/v1.6.0/"+Asset] = []byte("\x7fELF evil")
			return r, k, "1.6.0", "1.5.0"
		},
		"no signature": func(r fakeRelease, k ed25519.PublicKey) (fakeRelease, ed25519.PublicKey, string, string) {
			delete(r.files, SignatureURL+"/v1.6.0/SHA256SUMS.sig")
			return r, k, "1.6.0", "1.5.0"
		},
	} {
		dest := filepath.Join(t.TempDir(), "infra-audit-agent")
		_ = os.WriteFile(dest, []byte("old"), 0o755)
		rel, pub, _ := release(t, "1.6.0", bin)
		r, k, v, cur := tc(rel, pub)
		if err := update(context.Background(), r.get, v, cur, dest, k); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if got, _ := os.ReadFile(dest); string(got) != "old" {
			t.Errorf("%s: binary replaced", name)
		}
	}
}
