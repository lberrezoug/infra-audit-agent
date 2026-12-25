// Package upload sends an audit to the BERREZOUG Infrastructure Audit platform: enrollment with a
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
	"unicode"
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
	// Mode is "permanent" when the agent stays installed (empty: one audit).
	Mode string `json:"mode"`
	// Schedule is the rhythm of a permanent agent, checked by the caller.
	Schedule json.RawMessage `json:"schedule"`
}

// Orders are the only things the platform can ask: an audit, a removal.
// It can never send a command to run.
type Orders struct {
	Audit     bool `json:"audit"`
	Deep      bool `json:"deep"`
	Uninstall bool `json:"uninstall"`
}

// Answer is the reply to a heartbeat.
type Answer struct {
	Schedule json.RawMessage `json:"schedule"`
	Orders   Orders          `json:"orders"`
	// Update names the release this agent should run (checked and signed on GitHub).
	Update string `json:"update"`
}

// ErrRefused is a definitive answer of the platform (bad code, revoked key...).
var ErrRefused = errors.New("refused by the platform")

// RefusedError is a 4xx answer of the platform; it matches ErrRefused.
type RefusedError struct {
	Status int
	Msg    string
}

func (e *RefusedError) Error() string {
	return fmt.Sprintf("%v (%d): %s", ErrRefused, e.Status, e.Msg)
}

func (e *RefusedError) Is(target error) bool { return target == ErrRefused }

// Definitive says whether the platform refused the content itself (malformed,
// too large, not a valid audit): sending it again would be refused again.
// Other refusals (signature clock, firewall, upgrade) may pass later.
func Definitive(err error) bool {
	var r *RefusedError
	return errors.Is(err, ErrTooLarge) || errors.As(err, &r) && (r.Status == 400 || r.Status == 413 || r.Status == 422)
}

// ErrTooLarge means the audit is over MaxBody: it can never be sent.
var ErrTooLarge = errors.New("the audit is too large to be sent")

// ErrRevoked means the platform no longer knows the key of this server: a
// permanent agent removes itself.
var ErrRevoked = errors.New("the key of this server is revoked")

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
	e.Server, e.Client = sanitize(e.Server), sanitize(e.Client) // printed on the terminal of root
	return e, nil
}

// Send uploads the audit document, compressed and signed. The platform
// answers with the audit number, also when it already had this audit.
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
		return 0, fmt.Errorf("%w: %d bytes compressed, more than %d", ErrTooLarge, buf.Len(), MaxBody)
	}
	var r struct {
		Run int `json:"run"`
	}
	if err := c.signed(ctx, "/api/agent/audits", buf.Bytes(), true, keyID, priv, &r); err != nil {
		return 0, err
	}
	return r.Run, nil
}

// Heartbeat sends the state of a permanent agent and reads the orders.
func (c *Client) Heartbeat(ctx context.Context, beat any, keyID string, priv ed25519.PrivateKey) (Answer, error) {
	body, err := json.Marshal(beat)
	if err != nil {
		return Answer{}, err
	}
	var a Answer
	err = c.signed(ctx, "/api/agent/heartbeat", body, false, keyID, priv, &a)
	return a, err
}

// Goodbye tells the platform that the agent was removed from the server.
func (c *Client) Goodbye(ctx context.Context, keyID string, priv ed25519.PrivateKey) error {
	var ignored map[string]any
	return c.signed(ctx, "/api/agent/goodbye", []byte(`{"removed":true}`), false, keyID, priv, &ignored)
}

// signed posts a body signed with the key of this server (RFC 9421).
func (c *Client) signed(ctx context.Context, path string, body []byte, gzipped bool, keyID string, priv ed25519.PrivateKey, out any) error {
	target := c.Base.String() + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	nonce := make([]byte, 16)
	if _, err := io.ReadFull(c.Random, nonce); err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	digest := "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
	params := SignatureParams(c.Now().Unix(), hex.EncodeToString(nonce), keyID)
	sig := ed25519.Sign(priv, []byte(SignatureBase(http.MethodPost, target, digest, params)))
	// An opaque body: web application firewalls in front of the platform do not split it into
	// thousands of arguments (and refuse it). The signature covers its digest.
	req.Header.Set("Content-Type", "application/octet-stream")
	if gzipped {
		req.Header.Set("Content-Encoding", "gzip")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Digest", digest)
	req.Header.Set("Signature-Input", "sig1="+params)
	req.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(sig)+":")
	return c.do(req, out)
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
			Error   string `json:"error"`
			Revoked bool   `json:"revoked"`
		}
		_ = json.Unmarshal(raw, &e) // the status alone is enough when the body is not JSON
		msg := sanitize(e.Error)
		if msg == "" {
			msg = http.StatusText(resp.StatusCode)
		}
		if resp.StatusCode == http.StatusUnauthorized && e.Revoked {
			return fmt.Errorf("%w: %w: %s", ErrRevoked, ErrRefused, msg)
		}
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
			return fmt.Errorf("the platform answered %d: %s", resp.StatusCode, msg)
		}
		return &RefusedError{Status: resp.StatusCode, Msg: msg}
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
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
