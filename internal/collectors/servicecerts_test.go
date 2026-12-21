package collectors

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"testing/fstest"
	"time"
)

func selfSigned(t *testing.T, org string, until time.Time) *x509.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{Organization: []string{org}, CommonName: org},
		NotBefore: until.AddDate(-1, 0, 0), NotAfter: until}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func TestServiceCerts(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	old := certDial
	defer func() { certDial = old }()
	certDial = func(_ context.Context, port int, _ string) ([]*x509.Certificate, error) {
		if port == 995 {
			return nil, errors.New("refused")
		}
		return []*x509.Certificate{selfSigned(t, "Plesk", now.AddDate(0, 0, 30))}, nil
	}
	out := readServiceCerts(context.Background(), fstest.MapFS{"proc/sys/kernel/hostname": {Data: []byte("web.example.dz\n")}}, now)
	if len(out) != 4 {
		t.Fatalf("%v", out)
	}
	smtps := out[1].(map[string]any)
	if smtps["issuer"] != "Plesk" || smtps["self_signed"] != true || smtps["trusted"] != false || smtps["days_left"] != 30 {
		t.Fatalf("%v", smtps)
	}
	if out[3].(map[string]any)["status"] != "closed" {
		t.Fatalf("%v", out[3])
	}
}
