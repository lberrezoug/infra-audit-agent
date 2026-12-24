package upload

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestNewAcceptsOnlyHTTPSHosts(t *testing.T) {
	for _, bad := range []string{"http://x.example", "https://", "https://x.example/path", "https://u@x.example", "https://x.example?q=1", "ftp://x"} {
		if _, err := New(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if c, err := New("https://x.example/"); err != nil || c.Base.String() != "https://x.example" {
		t.Fatalf("good address refused: %v", err)
	}
}

func client(t *testing.T, srv *httptest.Server) *Client {
	t.Helper()
	c, err := New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP = srv.Client()
	c.Now = func() time.Time { return time.Unix(1_800_000_000, 0) }
	return c
}

func TestEnrollThenSignedSend(t *testing.T) {
	var pub ed25519.PublicKey
	var got []byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/agent/enroll":
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			if in["code"] != "ABCD-EFGH-JKMN-PQRS-TVWX-YZ23" {
				w.WriteHeader(401)
				_, _ = w.Write([]byte(`{"error":"invalid code"}`))
				return
			}
			pub, _ = base64.StdEncoding.DecodeString(in["public_key"])
			_, _ = w.Write([]byte(`{"key_id":"srv-7-ab12","server":"web-1","client":"ACME","deep":true}`))
		case "/api/agent/audits":
			if r.Header.Get("Content-Type") != "application/octet-stream" {
				t.Errorf("content type %q", r.Header.Get("Content-Type"))
			}
			body, _ := io.ReadAll(r.Body)
			sum := sha256.Sum256(body)
			digest := "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
			if r.Header.Get("Content-Digest") != digest {
				t.Error("digest mismatch")
			}
			m := regexp.MustCompile(`^sig1=(.*)$`).FindStringSubmatch(r.Header.Get("Signature-Input"))
			sig, _ := base64.StdEncoding.DecodeString(strings.Trim(strings.TrimPrefix(r.Header.Get("Signature"), "sig1="), ":"))
			base := SignatureBase("POST", "https://"+r.Host+"/api/agent/audits", digest, m[1])
			if !ed25519.Verify(pub, []byte(base), sig) {
				t.Error("bad signature")
			}
			if !strings.Contains(m[1], `keyid="srv-7-ab12"`) || !strings.Contains(m[1], "created=1800000000") {
				t.Errorf("params: %s", m[1])
			}
			zr, _ := gzip.NewReader(bytes.NewReader(body))
			got, _ = io.ReadAll(zr)
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"run":42}`))
		}
	}))
	defer srv.Close()
	c := client(t, srv)
	p, priv, _ := c.NewKey()

	if _, err := c.Enroll(context.Background(), "WRONG-CODE", p, "1.7.0"); !errors.Is(err, ErrRefused) {
		t.Fatalf("wrong code: %v", err)
	}
	e, err := c.Enroll(context.Background(), "ABCD-EFGH-JKMN-PQRS-TVWX-YZ23", p, "1.7.0")
	if err != nil || e.KeyID != "srv-7-ab12" || !e.Deep {
		t.Fatalf("enroll: %+v %v", e, err)
	}
	run, err := c.Send(context.Background(), []byte(`{"a":1}`), e.KeyID, priv)
	if err != nil || run != 42 || string(got) != `{"a":1}` {
		t.Fatalf("send: %d %v %q", run, err, got)
	}
}

func TestRefusesAnOddKeyIDAndKeepsErrorsShort(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/agent/enroll" {
			_, _ = w.Write([]byte(`{"key_id":"a\" b","server":"x"}`))
			return
		}
		w.WriteHeader(500)
		_, _ = w.Write([]byte(`{"error":"line\nbreak` + strings.Repeat("x", 500) + `"}`))
	}))
	defer srv.Close()
	c := client(t, srv)
	p, priv, _ := c.NewKey()
	if _, err := c.Enroll(context.Background(), "ABCD-EFGH-JKMN-PQRS-TVWX-YZ23", p, "1"); !errors.Is(err, ErrRefused) {
		t.Fatalf("odd key id accepted: %v", err)
	}
	_, err := c.Send(context.Background(), []byte(`{}`), "k", priv)
	if err == nil || errors.Is(err, ErrRefused) || strings.Contains(err.Error(), "\n") || len(err.Error()) > 300 {
		t.Fatalf("server error: %v", err)
	}
}

func TestRefusesAnAuditTooBig(t *testing.T) {
	c, _ := New("https://x.example")
	_, priv, _ := c.NewKey()
	big := make([]byte, MaxBody*2)
	_, _ = io.ReadFull(c.Random, big) // random data does not compress
	if _, err := c.Send(context.Background(), big, "k", priv); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("too big accepted: %v", err)
	}
}

func TestHeartbeatAnswersAndRefusals(t *testing.T) {
	status, body := 200, `{"orders":{"audit":true},"update":"1.7.0","schedule":{"full":"daily"}}`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agent/heartbeat" || r.Header.Get("Signature") == "" {
			t.Errorf("request %s", r.URL.Path)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	c := client(t, srv)
	_, priv, _ := ed25519.GenerateKey(nil)
	a, err := c.Heartbeat(context.Background(), map[string]int{"outbox": 0}, "k", priv)
	if err != nil || !a.Orders.Audit || a.Update != "1.7.0" {
		t.Fatalf("%+v %v", a, err)
	}
	status, body = 401, `{"error":"revoked","revoked":true}`
	if _, err := c.Heartbeat(context.Background(), nil, "k", priv); !errors.Is(err, ErrRevoked) || !errors.Is(err, ErrRefused) {
		t.Fatalf("revoked: %v", err)
	}
	status, body = 401, `{"error":"signature too old"}`
	if _, err := c.Heartbeat(context.Background(), nil, "k", priv); errors.Is(err, ErrRevoked) || Definitive(err) {
		t.Fatalf("plain 401: %v", err)
	}
	status, body = 422, `{"error":"bad audit"}`
	if _, err := c.Heartbeat(context.Background(), nil, "k", priv); !Definitive(err) {
		t.Fatalf("422: %v", err)
	}
	status = 503
	if _, err := c.Heartbeat(context.Background(), nil, "k", priv); err == nil || errors.Is(err, ErrRefused) {
		t.Fatalf("503: %v", err)
	}
}

func TestAnAuditTooLargeIsNeverSentAgain(t *testing.T) {
	c, err := New("https://platform.example")
	if err != nil {
		t.Fatal(err)
	}
	doc := make([]byte, MaxBody+1<<20)
	if _, err := rand.Read(doc); err != nil { // does not compress
		t.Fatal(err)
	}
	if _, err := c.Send(context.Background(), doc, "srv-1", nil); !errors.Is(err, ErrTooLarge) || !Definitive(err) {
		t.Errorf("got %v", err)
	}
}
