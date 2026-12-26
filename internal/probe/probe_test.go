package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func local(t *testing.T, h http.Handler) (*Local, func()) {
	srv := httptest.NewTLSServer(h)
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	return &Local{Port: port, Timeout: 2 * time.Second}, srv.Close
}

func TestCertReadsPeerCertificate(t *testing.T) {
	p, done := local(t, http.NotFoundHandler())
	defer done()
	c, err := p.Cert(context.Background(), "127.0.0.1", "example.com")
	if err != nil || c.NotAfter.IsZero() || !c.SelfSigned {
		t.Fatalf("got %+v %v", c, err)
	}
}

func TestStatusSendsHostAndDoesNotFollowRedirects(t *testing.T) {
	var host string
	p, done := local(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host = r.Host
		if r.URL.Path == "/moved" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer done()
	r, err := p.Get(context.Background(), "127.0.0.1", "lab-wp.test", "/.env")
	if code := r.Code; err != nil || code != 403 || host != "lab-wp.test" {
		t.Fatalf("code=%d host=%q err=%v", r.Code, host, err)
	}
	if r, _ := p.Get(context.Background(), "127.0.0.1", "lab-wp.test", "/moved"); r.Code != 302 {
		t.Fatalf("redirect followed: %d", r.Code)
	}
}

func TestStatusRejectsBadInput(t *testing.T) {
	p := &Local{Port: "1", Timeout: time.Second}
	if _, err := p.Get(context.Background(), "127.0.0.1", "a;b", "/x"); err == nil {
		t.Fatal("bad host accepted")
	}
	if _, err := p.Get(context.Background(), "127.0.0.1", "lab-wp.test", "http://evil/"); err == nil {
		t.Fatal("absolute URL accepted")
	}
}

func TestAddressMustBeAnIP(t *testing.T) {
	p := &Local{Port: "1", Timeout: time.Second}
	if _, err := p.Cert(context.Background(), "evil.example.com", "lab-wp.test"); err == nil {
		t.Fatal("host name accepted as address")
	}
}

func TestGetKeepsFewHeadersAndBoundedBody(t *testing.T) {
	p, done := local(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.24.0")
		w.Header().Set("Set-Cookie", "session=secret")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Write([]byte(strings.Repeat("A", 10000)))
	}))
	defer done()
	r, err := p.Get(context.Background(), "127.0.0.1", "lab-wp.test", "/")
	if err != nil || r.Code != 200 {
		t.Fatalf("%v %v", r.Code, err)
	}
	if len(r.Body) != MaxBody {
		t.Errorf("body %d bytes", len(r.Body))
	}
	if r.Header.Get("Set-Cookie") != "" || r.Header.Get("Server") != "nginx/1.24.0" || r.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("headers %v", r.Header)
	}
}

func TestGetDoesNotKeepConnectionsOpen(t *testing.T) {
	var keepAlive bool
	p, done := local(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		keepAlive = keepAlive || !r.Close
	}))
	defer done()
	for range 3 {
		if _, err := p.Get(context.Background(), "127.0.0.1", "example.com", "/"); err != nil {
			t.Fatal(err)
		}
	}
	if keepAlive {
		t.Error("each probe must close its connection")
	}
}

func TestOnlyAddressesOfThisServerAreProbed(t *testing.T) {
	// A stale address in Plesk must never send requests to another host.
	p := &Local{Port: "1", Timeout: time.Second}
	for _, addr := range []string{"192.0.2.1", "2001:db8::1"} {
		if _, err := p.Get(context.Background(), addr, "lab-wp.test", "/.env"); !errors.Is(err, errNotLocal) {
			t.Errorf("Get %s: %v", addr, err)
		}
		if _, err := p.Cert(context.Background(), addr, "lab-wp.test"); !errors.Is(err, errNotLocal) {
			t.Errorf("Cert %s: %v", addr, err)
		}
	}
}

func TestOldTLS(t *testing.T) {
	for name, c := range map[string]struct {
		min, max uint16
		old      bool
	}{"old versions kept": {tls.VersionTLS10, tls.VersionTLS13, true}, "1.1 only": {tls.VersionTLS11, tls.VersionTLS11, true}, "modern": {tls.VersionTLS12, tls.VersionTLS13, false}} {
		srv := httptest.NewUnstartedServer(http.NotFoundHandler())
		srv.TLS = &tls.Config{MinVersion: c.min, MaxVersion: c.max}
		srv.Config.ErrorLog = log.New(io.Discard, "", 0)
		srv.StartTLS()
		_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
		old, err := (&Local{Port: port, Timeout: 5 * time.Second}).OldTLS(context.Background(), "127.0.0.1", "a.example.test")
		if err != nil || old != c.old {
			t.Errorf("%s: %v %v", name, old, err)
		}
		srv.Close()
	}
	// An alert about something else than the version refuses nothing.
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS10, GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return nil, errors.New("unknown name") }} // #nosec G402 -- test server
	srv.StartTLS()
	defer srv.Close()
	_, other, _ := net.SplitHostPort(srv.Listener.Addr().String())
	if old, err := (&Local{Port: other, Timeout: 5 * time.Second}).OldTLS(context.Background(), "127.0.0.1", "a.example.test"); err == nil {
		t.Errorf("another alert was taken for a refusal: %v", old)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	_ = ln.Close()
	if _, err := (&Local{Port: port, Timeout: time.Second}).OldTLS(context.Background(), "127.0.0.1", "a.example.test"); err == nil {
		t.Error("no answer is not a refusal")
	}
}
