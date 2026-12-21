package collectors

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io/fs"
	"net"
	"strconv"
	"time"
)

// serviceCerts are the TLS services of the server whose certificate a client
// sees: the panel, and mail over SMTPS, IMAPS and POP3S.
var serviceCerts = []struct {
	Name string
	Port int
}{{"panel", 8443}, {"smtps", 465}, {"imaps", 993}, {"pop3s", 995}}

// certDial opens a TLS connection on the server itself; tests replace it.
var certDial = func(ctx context.Context, port int, host string) ([]*x509.Certificate, error) {
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: &tls.Config{
		ServerName: host, InsecureSkipVerify: true, // #nosec G402 -- read the certificate only; it is checked below
		MinVersion: tls.VersionTLS10,
	}}
	// The whole handshake is bounded: a port that accepts and never answers
	// must not hold the audit.
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return c.(*tls.Conn).ConnectionState().PeerCertificates, nil
}

// readServiceCerts reports, for each service, who issued its certificate,
// how long it remains valid, and whether a client trusts it for the name of
// the server. Nothing is sent but the TLS greeting.
func readServiceCerts(ctx context.Context, fsys fs.FS, now time.Time) []any {
	host := hostname(fsys)
	out := []any{}
	for _, s := range serviceCerts {
		e := map[string]any{"service": s.Name, "port": s.Port}
		chain, err := certDial(ctx, s.Port, host)
		if err != nil || len(chain) == 0 {
			e["status"] = "closed"
			out = append(out, e)
			continue
		}
		leaf := chain[0]
		issuer := leaf.Issuer.CommonName
		if len(leaf.Issuer.Organization) > 0 {
			issuer = leaf.Issuer.Organization[0]
		}
		e["status"] = "ok"
		e["issuer"] = siteText("issuer", issuer)
		e["days_left"] = int(leaf.NotAfter.Sub(now).Hours() / 24)
		e["self_signed"] = leaf.Issuer.String() == leaf.Subject.String()
		inter := x509.NewCertPool()
		for _, c := range chain[1:] {
			inter.AddCert(c)
		}
		opts := x509.VerifyOptions{Intermediates: inter, CurrentTime: now}
		if host != "" {
			opts.DNSName = host
		}
		_, verr := leaf.Verify(opts)
		e["trusted"] = verr == nil
		e["for_hostname"] = host != ""
		out = append(out, e)
	}
	return out
}
