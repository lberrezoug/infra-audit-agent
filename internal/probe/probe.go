// Package probe looks at the hosted sites from the server itself: it connects
// to the server's own address for each site, never to another host.
package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"agent/internal/runner"
)

// Cert is the part of a certificate the audit needs.
type Cert struct {
	NotAfter   time.Time
	Issuer     string
	SelfSigned bool
}

// Prober is what collectors use; Local is the real one.
type Prober interface {
	Cert(ctx context.Context, addr, host string) (Cert, error)
	Get(ctx context.Context, addr, host, path string) (Response, error)
	OldTLS(ctx context.Context, addr, host string) (bool, error)
}

// Local connects to the given address of this server on Port, with the
// site's name for TLS and HTTP.
type Local struct {
	Port    string
	Timeout time.Duration
	Plain   bool // HTTP without TLS (sites without HTTPS)
}

// PlainHTTP returns a prober for port 80 without TLS; other probers (fakes)
// are returned unchanged.
func PlainHTTP(p Prober) Prober {
	if l, ok := p.(*Local); ok {
		return &Local{Port: "80", Timeout: l.Timeout, Plain: true}
	}
	return p
}

// Slower returns the same prober with f times the time per request (second
// pass on a site whose slow pages timed out).
func (l *Local) Slower(f int) Prober {
	c := *l
	c.Timeout = l.Timeout * time.Duration(f)
	return &c
}

// NewLocal returns a prober for the HTTPS port.
// Ten seconds: busy sites were seen to take four for a page.
func NewLocal() *Local { return &Local{Port: "443", Timeout: 10 * time.Second} }

func (l *Local) target(addr, host string) (string, error) {
	ip, err := netip.ParseAddr(addr)
	if err != nil || !runner.DomainPattern.MatchString(host) {
		return "", errBadInput
	}
	if !ownAddress(ip) {
		return "", errNotLocal
	}
	return net.JoinHostPort(ip.String(), l.Port), nil
}

var errBadInput = errors.New("invalid host or path")

// ownAddress tells whether ip belongs to this server: the address stored by
// the panel may be out of date, and the audit never contacts another host.
func ownAddress(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if ip.IsLoopback() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Unmap() == ip {
			return true
		}
	}
	return false
}

var errNotLocal = errors.New("not an address of this server")

func (l *Local) tlsConfig(host string) *tls.Config {
	// The audit reads what the site presents, whether or not it is trusted:
	// an expired or self-signed certificate is a finding, not a reason to stop.
	// Only the addresses of the server's own sites are dialled, and the probe
	// sends no credential or cookie.
	return &tls.Config{ServerName: host, InsecureSkipVerify: true} // #nosec G402 -- reading untrusted certificates is the point of this probe
}

// maxIssuer is longer than the name of any real authority.
const maxIssuer = 128

func (l *Local) Cert(ctx context.Context, addr, host string) (Cert, error) {
	target, err := l.target(addr, host)
	if err != nil {
		return Cert{}, err
	}
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: l.Timeout}, Config: l.tlsConfig(host)}
	conn, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		return Cert{}, err
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return Cert{}, errors.New("no certificate")
	}
	c := certs[0]
	issuer := c.Issuer.CommonName
	if len(c.Issuer.Organization) > 0 {
		issuer = c.Issuer.Organization[0]
	}
	// The site chooses it when it signs its own certificate.
	if r := []rune(issuer); len(r) > maxIssuer {
		issuer = string(r[:maxIssuer])
	}
	return Cert{
		NotAfter:   c.NotAfter.UTC(),
		Issuer:     issuer,
		SelfSigned: bytes.Equal(c.RawIssuer, c.RawSubject),
	}, nil
}

// OldTLS tells whether the site still accepts TLS 1.0 or 1.1, which RFC 8996
// forbids. An error means that no answer was given, not that it refused.
func (l *Local) OldTLS(ctx context.Context, addr, host string) (bool, error) {
	target, err := l.target(addr, host)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, l.Timeout)
	defer cancel()
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", target)
	if err != nil {
		return false, err
	}
	defer raw.Close()
	cfg := l.tlsConfig(host)
	cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS10, tls.VersionTLS11 // #nosec G402 -- asking for the old versions is the point of this probe
	for _, list := range [][]*tls.CipherSuite{tls.CipherSuites(), tls.InsecureCipherSuites()} {
		for _, c := range list {
			cfg.CipherSuites = append(cfg.CipherSuites, c.ID)
		}
	}
	err = tls.Client(raw, cfg).HandshakeContext(ctx)
	if err == nil {
		return true, nil
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "remote error" && refusesVersion(op.Err) {
		return false, nil
	}
	return false, err
}

// refusesVersion tells the alerts that refuse a version (RFC 8446, section 6.2)
// from those about something else, such as an unknown name. crypto/tls does not
// export the type of its alerts, only their text.
func refusesVersion(alert error) bool {
	switch alert.Error() {
	case "tls: protocol version not supported", "tls: handshake failure", "tls: insufficient security level":
		return true
	}
	return false
}

// MaxBody is the most a Get reads of a response body.
const MaxBody = 2048

// Response is what Get keeps of an answer: the status, a few headers and the
// first MaxBody bytes of the body. The body only serves to recognise a file
// on the server; it must never be written to the audit document.
type Response struct {
	Code   int
	Header http.Header
	Body   []byte
}

// keptHeaders are the response headers Get returns.
var keptHeaders = []string{
	"Server", "X-Powered-By", "Strict-Transport-Security", "X-Content-Type-Options",
	"X-Frame-Options", "Content-Security-Policy", "Content-Type",
}

// Get asks for path on the site and keeps the start of the answer. Redirects
// are not followed.
func (l *Local) Get(ctx context.Context, addr, host, path string) (Response, error) {
	target, err := l.target(addr, host)
	if err != nil {
		return Response{}, err
	}
	if !strings.HasPrefix(path, "/") || strings.Contains(path, "//") {
		return Response{}, errBadInput
	}
	client := &http.Client{
		Timeout: l.Timeout,
		Transport: &http.Transport{
			TLSClientConfig: l.tlsConfig(host),
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: l.Timeout}).DialContext(ctx, network, target)
			},
			Proxy:              nil,
			DisableCompression: true,
			// One transport per call: a kept-alive connection would never be reused.
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	scheme := "https://"
	if l.Plain {
		scheme = "http://"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+host+path, nil)
	if err != nil {
		return Response{}, err
	}
	req.Header.Set("Range", "bytes=0-"+strconv.Itoa(MaxBody-1))
	resp, err := client.Do(req)
	if err != nil {
		return Response{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody))
	if err != nil {
		return Response{}, err
	}
	h := http.Header{}
	for _, k := range keptHeaders {
		for _, v := range resp.Header.Values(k) {
			h.Add(k, v)
		}
	}
	code := resp.StatusCode
	if code == http.StatusPartialContent {
		code = http.StatusOK
	}
	return Response{Code: code, Header: h, Body: body}, nil
}

// Fake answers from fixed tables, for tests.
type Fake struct {
	Certs     map[string]Cert
	Statuses  map[string]int      // key: host + path
	Responses map[string]Response // key: host + path
	Defaults  map[string]Response // key: host; answer for any other path
	Old       map[string]bool     // key: host; whether it accepts TLS 1.0 or 1.1 (absent: no answer)
	Fail      map[string]bool     // key: host + path, or host + "*" for every path; no answer
}

func (f Fake) Cert(_ context.Context, _, host string) (Cert, error) {
	c, ok := f.Certs[host]
	if !ok {
		return Cert{}, errors.New("no certificate")
	}
	return c, nil
}

func (f Fake) OldTLS(_ context.Context, _, host string) (bool, error) {
	old, ok := f.Old[host]
	if !ok {
		return false, errors.New("no answer")
	}
	return old, nil
}

// Get answers from Responses, then Statuses (code only), then Default, then 404.
func (f Fake) Get(_ context.Context, _, host, path string) (Response, error) {
	if f.Fail[host+path] || (f.Fail[host+"*"] && path != "/") {
		return Response{}, errors.New("no answer")
	}
	if r, ok := f.Responses[host+path]; ok {
		return r, nil
	}
	if c, ok := f.Statuses[host+path]; ok {
		return Response{Code: c, Header: http.Header{}}, nil
	}
	if r, ok := f.Defaults[host]; ok {
		return r, nil
	}
	return Response{Code: 404, Header: http.Header{}}, nil
}
