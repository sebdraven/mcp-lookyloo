package monitoring

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/sebdraven/mcp-lookyloo/internal/lookyloo"
)

var (
	cronFieldRe  = regexp.MustCompile(`^[0-9a-z*/,-]+$`)
	headerNameRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

// NamedFrequencies are the periods in seconds the service gives these values; any other frequency is a cron expression.
var NamedFrequencies = map[string]int{"hourly": 3600, "daily": 86400}

type InstanceSettings struct {
	MinFrequency int  `json:"min_frequency"`
	MaxCaptures  int  `json:"max_captures"`
	ForceExpire  bool `json:"force_expire"`
}

type Entry struct {
	UUID            string          `json:"uuid"`
	CaptureSettings json.RawMessage `json:"capture_settings,omitempty"`
	NextCapture     json.RawMessage `json:"next_capture,omitempty"`
	LastCapture     json.RawMessage `json:"last_capture,omitempty"`
	NumberCaptures  int             `json:"number_captures"`
}

func (e Entry) URL() string {
	var cs struct {
		URL string `json:"url"`
	}
	if json.Unmarshal(e.CaptureSettings, &cs) != nil {
		return ""
	}
	return cs.URL
}

type CaptureSettings struct {
	URL               string            `json:"url"`
	UserAgent         string            `json:"user_agent,omitempty"`
	Browser           string            `json:"browser,omitempty"`
	DeviceName        string            `json:"device_name,omitempty"`
	Referer           string            `json:"referer,omitempty"`
	Headers           map[string]string `json:"headers,omitempty"`
	JavaScriptEnabled *bool             `json:"java_script_enabled,omitempty"`
	AllowTracking     *bool             `json:"allow_tracking,omitempty"`
	Listing           *bool             `json:"listing,omitempty"`
}

type MonitorParams struct {
	Capture           *CaptureSettings
	Frequency         string
	ExpireAt          time.Time
	NeverExpire       bool
	Collection        string
	NotificationEmail string
}

type notificationSettings struct {
	Email string `json:"email"`
}

type monitorFields struct {
	CaptureSettings *CaptureSettings      `json:"capture_settings,omitempty"`
	Frequency       string                `json:"frequency,omitempty"`
	ExpireAt        *float64              `json:"expire_at,omitempty"`
	NeverExpire     bool                  `json:"never_expire,omitempty"`
	Collection      string                `json:"collection,omitempty"`
	Notification    *notificationSettings `json:"notification,omitempty"`
}

func hasControl(s string) bool {
	return strings.IndexFunc(s, unicode.IsControl) >= 0
}

func (s CaptureSettings) clean() (CaptureSettings, error) {
	u := strings.TrimSpace(s.URL)
	pu, err := url.Parse(u)
	if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" || strings.ContainsAny(u, " \t") {
		return CaptureSettings{}, fmt.Errorf("monitoring: the capture url must be an http(s) URL, got %q", u)
	}
	// Listing is forced to false whatever the input: a monitor never puts its captures on the index of the Lookyloo instance.
	out := CaptureSettings{
		URL:               u,
		UserAgent:         strings.TrimSpace(s.UserAgent),
		DeviceName:        strings.TrimSpace(s.DeviceName),
		Referer:           strings.TrimSpace(s.Referer),
		JavaScriptEnabled: s.JavaScriptEnabled,
		AllowTracking:     s.AllowTracking,
		Listing:           new(false),
	}
	if b := strings.ToLower(strings.TrimSpace(s.Browser)); b != "" {
		if !slices.Contains(lookyloo.Browsers, b) {
			return CaptureSettings{}, fmt.Errorf("monitoring: browser_name must be one of %s", strings.Join(lookyloo.Browsers, ", "))
		}
		out.Browser = b
	}
	for _, v := range []string{out.UserAgent, out.DeviceName, out.Referer} {
		if hasControl(v) {
			return CaptureSettings{}, errors.New("monitoring: user_agent, device_name and referer must not hold control characters")
		}
	}
	if len(s.Headers) > 0 {
		out.Headers = make(map[string]string, len(s.Headers))
		for name, value := range s.Headers {
			if !headerNameRe.MatchString(name) || hasControl(value) {
				return CaptureSettings{}, fmt.Errorf("monitoring: invalid header %q", name)
			}
			out.Headers[name] = strings.TrimSpace(value)
		}
	}
	return out, nil
}

// normaliseFrequency lowercases as the service does; a cron expression has the 5 fields cron_converter requires.
func normaliseFrequency(s string) (string, error) {
	f := strings.ToLower(strings.TrimSpace(s))
	if f == "" {
		return "", nil
	}
	if _, ok := NamedFrequencies[f]; ok {
		return f, nil
	}
	fields := strings.Fields(f)
	if len(fields) != 5 {
		return "", fmt.Errorf("monitoring: frequency %q: want hourly, daily or a 5-field cron expression", s)
	}
	for _, field := range fields {
		if !cronFieldRe.MatchString(field) {
			return "", fmt.Errorf("monitoring: frequency %q: want hourly, daily or a 5-field cron expression", s)
		}
	}
	return strings.Join(fields, " "), nil
}

func (p MonitorParams) fields(update bool, now time.Time) (monitorFields, error) {
	var f monitorFields
	if p.Capture != nil {
		cs, err := p.Capture.clean()
		if err != nil {
			return monitorFields{}, err
		}
		f.CaptureSettings = &cs
	} else if !update {
		return monitorFields{}, errors.New("monitoring: capture settings with an http(s) url are required")
	}
	freq, err := normaliseFrequency(p.Frequency)
	if err != nil {
		return monitorFields{}, err
	}
	if freq == "" && !update {
		return monitorFields{}, errors.New("monitoring: frequency is required: hourly, daily or a 5-field cron expression")
	}
	f.Frequency = freq
	if p.NeverExpire && !p.ExpireAt.IsZero() {
		return monitorFields{}, errors.New("monitoring: expire_at and never_expire are exclusive")
	}
	f.NeverExpire = p.NeverExpire
	if !p.ExpireAt.IsZero() {
		if !p.ExpireAt.After(now) {
			return monitorFields{}, fmt.Errorf("monitoring: expire_at %s is not in the future", p.ExpireAt.UTC().Format(time.RFC3339))
		}
		ts := float64(p.ExpireAt.Unix())
		f.ExpireAt = &ts
	}
	if col := strings.TrimSpace(p.Collection); col != "" {
		if err := checkCollection(col); err != nil {
			return monitorFields{}, err
		}
		f.Collection = col
	}
	if e := strings.TrimSpace(p.NotificationEmail); e != "" {
		if a, err := mail.ParseAddress(e); err != nil || a.Address != e {
			return monitorFields{}, fmt.Errorf("monitoring: notification must be a bare email address, got %q", e)
		}
		f.Notification = &notificationSettings{Email: e}
	}
	return f, nil
}

func checkCollection(col string) error {
	if hasControl(col) || strings.Contains(col, "/") {
		return fmt.Errorf("monitoring: invalid collection %q", col)
	}
	return nil
}

func (c *Client) InstanceSettings(ctx context.Context) (InstanceSettings, error) {
	raw, err := c.doJSON(ctx, request{method: http.MethodGet, path: "/json/settings", auth: authOptional})
	if err != nil {
		return InstanceSettings{}, err
	}
	var s InstanceSettings
	if err := json.Unmarshal(raw, &s); err != nil {
		return InstanceSettings{}, fmt.Errorf("monitoring GET /json/settings: decoding the response: %w", err)
	}
	return s, nil
}

// checkFrequency compares hourly and daily with min_frequency when the instance gives it; the service clamps cron schedules itself.
func (c *Client) checkFrequency(ctx context.Context, freq string) error {
	period := NamedFrequencies[freq]
	if period == 0 {
		return nil
	}
	s, err := c.InstanceSettings(ctx)
	if err != nil {
		return nil
	}
	if s.MinFrequency > period {
		return fmt.Errorf("monitoring: frequency %s (every %ds) is shorter than the min_frequency of the instance (%ds)", freq, period, s.MinFrequency)
	}
	return nil
}

// Collections are complete only with a key: anonymously, the service hides names of 30 characters or more.
func (c *Client) Collections(ctx context.Context) ([]string, error) {
	raw, err := c.doJSON(ctx, request{method: http.MethodGet, path: "/json/collections", auth: authOptional})
	if err != nil {
		return nil, err
	}
	out := []string{}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("monitoring GET /json/collections: decoding the response: %w", err)
	}
	slices.Sort(out)
	return out, nil
}

func (c *Client) Monitored(ctx context.Context, collection string) ([]Entry, error) {
	return c.entries(ctx, "monitored", collection)
}

func (c *Client) Expired(ctx context.Context, collection string) ([]Entry, error) {
	return c.entries(ctx, "expired", collection)
}

func (c *Client) entries(ctx context.Context, index, collection string) ([]Entry, error) {
	path := "/json/" + index
	if col := strings.TrimSpace(collection); col != "" {
		if err := checkCollection(col); err != nil {
			return nil, err
		}
		path += "/" + url.PathEscape(col)
	}
	raw, err := c.doJSON(ctx, request{method: http.MethodGet, path: path, auth: authOptional})
	if err != nil {
		return nil, err
	}
	out := []Entry{}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("monitoring GET %s: decoding the response: %w", path, err)
	}
	slices.SortFunc(out, func(a, b Entry) int { return strings.Compare(a.UUID, b.UUID) })
	return out, nil
}

func (c *Client) Changes(ctx context.Context, uuid string) (json.RawMessage, error) {
	path, err := monitorPath("/json/changes/", uuid)
	if err != nil {
		return nil, err
	}
	return c.doJSON(ctx, request{method: http.MethodGet, path: path, auth: authOptional})
}

// MonitorSettings decodes twice: the route returns the JSON dump of the settings as a JSON string.
func (c *Client) MonitorSettings(ctx context.Context, uuid string) (json.RawMessage, error) {
	path, err := monitorPath("/settings_monitor/", uuid)
	if err != nil {
		return nil, err
	}
	raw, err := c.doJSON(ctx, request{method: http.MethodGet, path: path, auth: authOptional})
	if err != nil {
		return nil, err
	}
	var dump string
	if err := json.Unmarshal(raw, &dump); err != nil {
		return raw, nil
	}
	inner := []byte(strings.TrimSpace(dump))
	if !json.Valid(inner) {
		return nil, fmt.Errorf("monitoring GET %s: the settings are not JSON: %s", path, truncate(dump, maxErrorBodyLen))
	}
	return json.RawMessage(inner), nil
}

func (c *Client) currentCollection(ctx context.Context, uuid string) (string, error) {
	raw, err := c.MonitorSettings(ctx, uuid)
	if err != nil {
		return "", err
	}
	var s struct {
		Collection string `json:"collection"`
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", fmt.Errorf("monitoring: decoding the settings of %s: %w", uuid, err)
	}
	return s.Collection, nil
}

// Monitor returns the UUID of the new monitor, or of the one that already monitors the same capture settings.
func (c *Client) Monitor(ctx context.Context, p MonitorParams) (string, error) {
	f, err := p.fields(false, c.now())
	if err != nil {
		return "", err
	}
	if err := c.checkFrequency(ctx, f.Frequency); err != nil {
		return "", err
	}
	return c.postMonitor(ctx, request{method: http.MethodPost, path: "/monitor", body: f, auth: authOptional})
}

// UpdateMonitor keeps the current collection when p has none: the service would clear it.
func (c *Client) UpdateMonitor(ctx context.Context, uuid string, p MonitorParams) (string, error) {
	path, err := monitorPath("/update_monitor/", uuid)
	if err != nil {
		return "", err
	}
	f, err := p.fields(true, c.now())
	if err != nil {
		return "", err
	}
	if f == (monitorFields{}) {
		return "", errors.New("monitoring: nothing to update")
	}
	if _, err := c.token(ctx, authRequired); err != nil {
		return "", fmt.Errorf("monitoring POST %s: %w", path, err)
	}
	if err := c.checkFrequency(ctx, f.Frequency); err != nil {
		return "", err
	}
	if f.Collection == "" {
		if f.Collection, err = c.currentCollection(ctx, uuid); err != nil {
			return "", err
		}
	}
	return c.postMonitor(ctx, request{method: http.MethodPost, path: path, body: f, auth: authRequired})
}

func (c *Client) postMonitor(ctx context.Context, r request) (string, error) {
	b, err := c.doBody(ctx, r, maxTextBodyBytes)
	if err != nil {
		return "", err
	}
	return parseMonitorUUID(r.method, r.path, b)
}

// parseMonitorUUID accepts the UUID bare, as the service sends it, or as a JSON string.
func parseMonitorUUID(method, path string, b []byte) (string, error) {
	s := string(b)
	var quoted string
	if err := json.Unmarshal(b, &quoted); err == nil {
		s = strings.TrimSpace(quoted)
	}
	if id, err := NormaliseUUID(s); err == nil {
		return id, nil
	}
	if me := errorEnvelope(b); me != nil {
		me.Method, me.Path = method, path
		return "", me
	}
	return "", fmt.Errorf("monitoring %s %s: the response is not a monitor UUID: %s", method, path, truncate(s, 200))
}

func (c *Client) StartMonitor(ctx context.Context, uuid string) error {
	return c.toggle(ctx, "/start_monitor/", uuid)
}

func (c *Client) StopMonitor(ctx context.Context, uuid string) error {
	return c.toggle(ctx, "/stop_monitor/", uuid)
}

func (c *Client) toggle(ctx context.Context, prefix, uuid string) error {
	path, err := monitorPath(prefix, uuid)
	if err != nil {
		return err
	}
	raw, err := c.doJSON(ctx, request{method: http.MethodPost, path: path, auth: authRequired})
	if err != nil {
		return err
	}
	var ok bool
	if err := json.Unmarshal(raw, &ok); err != nil || !ok {
		return fmt.Errorf("monitoring POST %s: unexpected answer %s", path, truncate(string(raw), 200))
	}
	return nil
}
