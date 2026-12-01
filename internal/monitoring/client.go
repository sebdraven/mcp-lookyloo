// Package monitoring is a client for the API of Lookyloo Monitoring, a service separate from the Lookyloo instance.
package monitoring

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/sebdraven/mcp-lookyloo/internal/lookyloo"
)

const (
	DefaultTimeout   = 60 * time.Second
	maxErrorBodyLen  = 512
	maxJSONBodyBytes = 64 << 20
	maxTextBodyBytes = 4096
)

type Client struct {
	baseURL   string
	userAgent string
	http      *http.Client
	tokens    TokenSource
	now       func() time.Time
}

type Option func(*Client)

func WithHTTPClient(h *http.Client) Option {
	return func(c *Client) { c.http = h }
}

func WithVersion(v string) Option {
	return func(c *Client) { c.userAgent = "mcp-lookyloo/" + v }
}

func WithTokenSource(ts TokenSource) Option {
	return func(c *Client) { c.tokens = ts }
}

func WithClock(now func() time.Time) Option {
	return func(c *Client) { c.now = now }
}

func New(baseURL string, opts ...Option) *Client {
	c := &Client{
		baseURL:   strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		userAgent: "mcp-lookyloo/dev",
		http:      &http.Client{Timeout: DefaultTimeout},
		now:       time.Now,
	}
	for _, o := range opts {
		o(c)
	}
	if c.tokens == nil {
		c.tokens = NewResolver(c.GetToken)
	}
	return c
}

func (c *Client) BaseURL() string { return c.baseURL }

type authMode int

const (
	authNone authMode = iota
	authOptional
	authRequired
)

type request struct {
	method string
	path   string
	body   any
	auth   authMode
}

type APIError struct {
	StatusCode int
	Method     string
	Path       string
	Body       string
}

func (e *APIError) Error() string {
	msg := fmt.Sprintf("monitoring %s %s: HTTP %d", e.Method, e.Path, e.StatusCode)
	switch e.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		msg += " (authentication rejected or required)"
	case http.StatusNotFound:
		msg += " (not found)"
	}
	if b := strings.TrimSpace(e.Body); b != "" {
		msg += ": " + b
	}
	return msg
}

// MonitoringError is an error the service reports in a JSON body, {"error": …} or {"message": …}, often with HTTP 200.
type MonitoringError struct {
	Method  string
	Path    string
	Message string
}

func (e *MonitoringError) Error() string {
	return fmt.Sprintf("monitoring %s %s: %s", e.Method, e.Path, e.Message)
}

func (c *Client) do(ctx context.Context, r request) (*http.Response, error) {
	token, err := c.token(ctx, r.auth)
	if err != nil {
		return nil, fmt.Errorf("monitoring %s %s: %w", r.method, r.path, err)
	}
	var body io.Reader
	if r.body != nil {
		b, err := json.Marshal(r.body)
		if err != nil {
			return nil, fmt.Errorf("monitoring %s %s: encoding the request: %w", r.method, r.path, err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, r.method, c.baseURL+r.path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.userAgent)
	if r.body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("monitoring %s %s: %w", r.method, r.path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyLen))
		resp.Body.Close()
		return nil, &APIError{StatusCode: resp.StatusCode, Method: r.method, Path: r.path, Body: string(b)}
	}
	return resp, nil
}

func (c *Client) token(ctx context.Context, mode authMode) (string, error) {
	if mode == authNone {
		return "", nil
	}
	t, err := c.tokens.Token(ctx)
	if err == nil && t != "" {
		return t, nil
	}
	if mode == authRequired {
		if err == nil {
			err = ErrNoToken
		}
		return "", err
	}
	return "", nil
}

func (c *Client) doBody(ctx context.Context, r request, limit int) ([]byte, error) {
	resp, err := c.do(ctx, r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		return nil, fmt.Errorf("monitoring %s %s: reading the response: %w", r.method, r.path, err)
	}
	if len(b) > limit {
		return nil, fmt.Errorf("monitoring %s %s: the response is larger than %d bytes", r.method, r.path, limit)
	}
	return bytes.TrimSpace(b), nil
}

func (c *Client) doJSON(ctx context.Context, r request) (json.RawMessage, error) {
	b, err := c.doBody(ctx, r, maxJSONBodyBytes)
	if err != nil {
		return nil, err
	}
	if !json.Valid(b) {
		return nil, fmt.Errorf("monitoring %s %s: the response is not JSON: %s", r.method, r.path, truncate(string(b), maxErrorBodyLen))
	}
	if me := errorEnvelope(b); me != nil {
		me.Method, me.Path = r.method, r.path
		return nil, me
	}
	return json.RawMessage(b), nil
}

// errorEnvelope recognises an object whose only key is error (json/changes, get_token) or message (flask-restx, start/stop_monitor).
func errorEnvelope(b []byte) *MonitoringError {
	if len(b) == 0 || b[0] != '{' {
		return nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil || len(m) != 1 {
		return nil
	}
	for _, k := range []string{"error", "message"} {
		raw, ok := m[k]
		if !ok {
			continue
		}
		me := &MonitoringError{}
		var s string
		if err := json.Unmarshal(raw, &s); err == nil {
			me.Message = s
		} else {
			me.Message = string(raw)
		}
		return me
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func NormaliseUUID(s string) (string, error) {
	id, err := lookyloo.NormaliseUUID(s)
	if err != nil {
		return "", fmt.Errorf("monitoring: %q is not a monitor UUID", s)
	}
	return id, nil
}

func monitorPath(prefix, uuid string) (string, error) {
	id, err := NormaliseUUID(uuid)
	if err != nil {
		return "", err
	}
	return prefix + id, nil
}
