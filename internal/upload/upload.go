// Package upload sends an audit to the Reperio platform: enrollment with a
// one-time code, then one upload signed with a key made on this server.
//
// The upload is signed as HTTP message signatures (RFC 9421) over the method,
// the target URI and the Content-Digest (RFC 9530) of the body as sent.
// The private key lives only in memory: nothing is written to disk.
package upload

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// MaxBody is the largest compressed audit the platform accepts.
const MaxBody = 5 << 20

// Client talks to one platform.
type Client struct {
	Base   *url.URL // https://platform.example (no path, no query)
	HTTP   *http.Client
	Now    func() time.Time
	Random io.Reader
}

// Enrollment is what the platform answers to a valid code.
type Enrollment struct {
	KeyID  string `json:"key_id"`
	Server string `json:"server"`
	Client string `json:"client"`
	Deep   bool   `json:"deep"`
}

// ErrRefused is a definitive answer of the platform (bad code, revoked key...).
var ErrRefused = errors.New("refused by the platform")

// New checks the platform address: https only, host only.
func New(platform string) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(platform, "/"))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("the platform must be an https:// address without path")
	}
	u.Path = ""
	return &Client{
		Base:   u,
		HTTP:   &http.Client{Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		Now:    time.Now,
		Random: rand.Reader,
	}, nil
}

// NewKey makes the key of this server, in memory only.
func (c *Client) NewKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(c.Random)
}

// Enroll exchanges the one-time code for the identity of the key.
func (c *Client) Enroll(ctx context.Context, code string, pub ed25519.PublicKey, agentVersion string) (Enrollment, error) {
	body, _ := json.Marshal(map[string]string{ // a map of strings always encodes
		"code":          code,
		"public_key":    base64.StdEncoding.EncodeToString(pub),
		"agent_version": agentVersion,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Base.String()+"/api/agent/enroll", bytes.NewReader(body))
	if err != nil {
		return Enrollment{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	var e Enrollment
	if err := c.do(req, &e); err != nil {
		return Enrollment{}, err
	}
	if !validKeyID(e.KeyID) {
		return Enrollment{}, fmt.Errorf("%w: unexpected answer", ErrRefused)
	}
	return e, nil
}

// Send uploads the audit document, compressed and signed.
func (c *Client) Send(ctx context.Context, doc []byte, keyID string, priv ed25519.PrivateKey) (int, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(doc); err != nil {
		return 0, err
	}
	if err := zw.Close(); err != nil {
		return 0, err
	}
	if buf.Len() > MaxBody {
		return 0, fmt.Errorf("the compressed audit is %d bytes, more than %d", buf.Len(), MaxBody)
	}
	body := buf.Bytes()
	target := c.Base.String() + "/api/agent/audits"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	nonce := make([]byte, 16)
	if _, err := io.ReadFull(c.Random, nonce); err != nil {
		return 0, err
	}
	sum := sha256.Sum256(body)
	digest := "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
	params := SignatureParams(c.Now().Unix(), hex.EncodeToString(nonce), keyID)
	sig := ed25519.Sign(priv, []byte(SignatureBase(http.MethodPost, target, digest, params)))
	// An opaque body: web application firewalls in front of the platform do not split it into
	// thousands of arguments (and refuse it). The signature covers its digest.
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Digest", digest)
	req.Header.Set("Signature-Input", "sig1="+params)
	req.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(sig)+":")
	var r struct {
		Run int `json:"run"`
	}
	if err := c.do(req, &r); err != nil {
		return 0, err
	}
	return r.Run, nil
}

// SignatureParams is the value of the signature parameters (RFC 9421 section 2.3).
func SignatureParams(created int64, nonce, keyID string) string {
	return `("@method" "@target-uri" "content-digest");created=` + strconv.FormatInt(created, 10) +
		`;nonce="` + nonce + `";keyid="` + keyID + `";alg="ed25519"`
}

// SignatureBase is the signed text (RFC 9421 section 2.5).
func SignatureBase(method, target, digest, params string) string {
	return `"@method": ` + method + "\n" +
		`"@target-uri": ` + target + "\n" +
		`"content-digest": ` + digest + "\n" +
		`"@signature-params": ` + params
}

// do sends the request and decodes a JSON answer of at most 64 KB.
func (c *Client) do(req *http.Request, out any) error {
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach the platform: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return fmt.Errorf("cannot read the answer of the platform: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &e) // the status alone is enough when the body is not JSON
		msg := sanitize(e.Error)
		if msg == "" {
			msg = http.StatusText(resp.StatusCode)
		}
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
			return fmt.Errorf("the platform answered %d: %s", resp.StatusCode, msg)
		}
		return fmt.Errorf("%w (%d): %s", ErrRefused, resp.StatusCode, msg)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("unexpected answer of the platform: %w", err)
	}
	return nil
}

// validKeyID accepts the identifiers the platform makes: letters, digits, "-", "_", ".".
func validKeyID(s string) bool {
	if s == "" || len(s) > 100 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

// sanitize keeps a short printable message from the platform.
func sanitize(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
