package monitoring

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	monitorUUID = "6f1c4a1e-3b5d-4c7a-9e2f-0a1b2c3d4e5f"
	unknownUUID = "00000000-0000-4000-8000-000000000000"
	uuidText    = "text/html; charset=utf-8"
)

var clock = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("fixture %s: %v", name, err)
	}
	return b
}

type reply struct {
	status  int
	fixture string
	body    string
	ctype   string
}

type hit struct {
	method string
	path   string
	header http.Header
	body   []byte
}

type server struct {
	t      *testing.T
	routes map[string]reply
	mu     sync.Mutex
	hits   []hit
}

func serve(t *testing.T, routes map[string]reply) (*server, string) {
	t.Helper()
	for k, rep := range routes {
		if rep.fixture != "" {
			rep.body = string(fixture(t, rep.fixture))
			routes[k] = rep
		}
	}
	s := &server{t: t, routes: routes}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return s, srv.URL
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	path := r.URL.EscapedPath()
	s.mu.Lock()
	s.hits = append(s.hits, hit{method: r.Method, path: path, header: r.Header.Clone(), body: body})
	rep, ok := s.routes[r.Method+" "+path]
	s.mu.Unlock()
	if !ok {
		s.t.Errorf("unexpected request %s %s", r.Method, path)
		http.NotFound(w, r)
		return
	}
	ctype := rep.ctype
	if ctype == "" {
		ctype = "application/json"
	}
	w.Header().Set("Content-Type", ctype)
	if rep.status != 0 {
		w.WriteHeader(rep.status)
	}
	w.Write([]byte(rep.body))
}

func (s *server) got() []hit {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]hit(nil), s.hits...)
}

func noCall(t *testing.T) string {
	t.Helper()
	_, u := serve(t, map[string]reply{})
	return u
}

func newClient(baseURL, token string) *Client {
	return New(baseURL, WithTokenSource(StaticToken(token)), WithClock(func() time.Time { return clock }))
}

func keys(m map[string]any) []string {
	return slices.Sorted(maps.Keys(m))
}

func postedBody(t *testing.T, s *server) map[string]any {
	t.Helper()
	for _, h := range s.got() {
		if h.method != http.MethodPost {
			continue
		}
		if ct := h.header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type = %q", ct)
		}
		var m map[string]any
		if err := json.Unmarshal(h.body, &m); err != nil {
			t.Fatalf("body %s: %v", h.body, err)
		}
		return m
	}
	t.Fatal("nothing was posted")
	return nil
}

func TestNewTrimsBaseURL(t *testing.T) {
	if got := New(" https://monitoring.example.org/ ").BaseURL(); got != "https://monitoring.example.org" {
		t.Errorf("base URL = %q", got)
	}
}

func TestAuthorizationIsTheRawKey(t *testing.T) {
	s, u := serve(t, map[string]reply{"GET /json/collections": {fixture: "collections.json"}})
	c := New(u, WithVersion("1.2.3"), WithTokenSource(StaticToken("KEY")))
	if _, err := c.Collections(context.Background()); err != nil {
		t.Fatal(err)
	}
	h := s.got()[0].header
	if got := h.Get("Authorization"); got != "KEY" {
		t.Errorf("Authorization = %q, want the raw key", got)
	}
	if got := h.Get("User-Agent"); got != "mcp-lookyloo/1.2.3" {
		t.Errorf("User-Agent = %q", got)
	}
}

func TestReadsWithoutKeySendNoAuthorization(t *testing.T) {
	s, u := serve(t, map[string]reply{"GET /json/settings": {fixture: "settings.json"}})
	if _, err := newClient(u, "").InstanceSettings(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := s.got()[0].header.Get("Authorization"); got != "" {
		t.Errorf("Authorization = %q without a key", got)
	}
}

func TestInstanceSettings(t *testing.T) {
	_, u := serve(t, map[string]reply{"GET /json/settings": {fixture: "settings.json"}})
	s, err := newClient(u, "").InstanceSettings(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s != (InstanceSettings{MinFrequency: 30, MaxCaptures: 10, ForceExpire: true}) {
		t.Errorf("settings = %+v", s)
	}
}

func TestCollections(t *testing.T) {
	_, u := serve(t, map[string]reply{"GET /json/collections": {fixture: "collections.json"}})
	got, err := newClient(u, "").Collections(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"brand-watch", "phishing-kits"}) {
		t.Errorf("collections = %v", got)
	}
}

func TestMonitoredAndExpired(t *testing.T) {
	s, u := serve(t, map[string]reply{
		"GET /json/monitored":               {fixture: "monitored.json"},
		"GET /json/monitored/brand%20watch": {fixture: "monitored.json"},
		"GET /json/expired":                 {fixture: "expired.json"},
	})
	c := newClient(u, "")
	ctx := context.Background()

	mon, err := c.Monitored(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(mon) != 2 || mon[0].UUID != monitorUUID || mon[0].URL() != "https://example.com/" || mon[0].LastCapture != nil {
		t.Fatalf("monitored = %+v", mon)
	}
	if mon[1].NumberCaptures != 3 || string(mon[1].NextCapture) != `"Wed, 02 Dec 2026 10:00:00 GMT"` || mon[1].URL() != "https://example.org/login" {
		t.Errorf("second entry = %+v", mon[1])
	}
	if _, err := c.Monitored(ctx, "brand watch"); err != nil {
		t.Fatal(err)
	}
	exp, err := c.Expired(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(exp) != 1 || exp[0].NumberCaptures != 11 || exp[0].NextCapture != nil {
		t.Errorf("expired = %+v", exp)
	}
	if _, err := c.Expired(ctx, "a/b"); err == nil {
		t.Error("a collection with a slash was accepted")
	}
	if n := len(s.got()); n != 3 {
		t.Errorf("%d requests, want 3", n)
	}
}

func TestChanges(t *testing.T) {
	_, u := serve(t, map[string]reply{"GET /json/changes/" + monitorUUID: {fixture: "changes.json"}})
	raw, err := newClient(u, "").Changes(context.Background(), strings.ToUpper(monitorUUID))
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil || out["different"] != true {
		t.Errorf("changes = %s", raw)
	}
}

func TestMonitorSettingsDecodesTheDump(t *testing.T) {
	_, u := serve(t, map[string]reply{"GET /settings_monitor/" + monitorUUID: {fixture: "settings_monitor.json"}})
	raw, err := newClient(u, "").MonitorSettings(context.Background(), monitorUUID)
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Frequency  string  `json:"frequency"`
		Collection string  `json:"collection"`
		ExpireAt   float64 `json:"expire_at"`
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatalf("settings %s: %v", raw, err)
	}
	if s.Frequency != "hourly" || s.Collection != "brand-watch" || s.ExpireAt != 1798761600 {
		t.Errorf("settings = %+v", s)
	}
}

func TestErrorEnvelopes(t *testing.T) {
	_, u := serve(t, map[string]reply{
		"GET /json/changes/" + monitorUUID:  {fixture: "changes_error.json"},
		"POST /stop_monitor/" + monitorUUID: {fixture: "already_expired.json"},
	})
	c := newClient(u, "KEY")
	ctx := context.Background()
	var me *MonitoringError

	_, err := c.Changes(ctx, monitorUUID)
	if !errors.As(err, &me) || !strings.Contains(me.Message, "nothing to compare") {
		t.Errorf("changes error = %v", err)
	}
	err = c.StopMonitor(ctx, monitorUUID)
	if !errors.As(err, &me) || !strings.Contains(me.Message, "already expired") {
		t.Errorf("stop error = %v", err)
	}
}

func TestErrorEnvelopeNeedsASingleKey(t *testing.T) {
	for body, want := range map[string]string{
		`{"error": "boom"}`:              "boom",
		`{"message": "boom"}`:            "boom",
		`{"error": "boom", "uuid": "x"}`: "",
		`{"different": false}`:           "",
		`["error"]`:                      "",
	} {
		me := errorEnvelope([]byte(body))
		if (me == nil) != (want == "") || (me != nil && me.Message != want) {
			t.Errorf("%s: envelope = %+v", body, me)
		}
	}
}

func TestHTTPErrors(t *testing.T) {
	_, u := serve(t, map[string]reply{
		"POST /start_monitor/" + monitorUUID:   {status: http.StatusUnauthorized, fixture: "auth_required.json"},
		"GET /settings_monitor/" + unknownUUID: {status: http.StatusInternalServerError, body: "<title>500 Internal Server Error</title>", ctype: "text/html"},
	})
	c := newClient(u, "BAD")
	ctx := context.Background()
	var ae *APIError

	err := c.StartMonitor(ctx, monitorUUID)
	if !errors.As(err, &ae) || ae.StatusCode != http.StatusUnauthorized || !strings.Contains(err.Error(), "authentication rejected or required") {
		t.Errorf("start error = %v", err)
	}
	_, err = c.MonitorSettings(ctx, unknownUUID)
	if !errors.As(err, &ae) || ae.StatusCode != http.StatusInternalServerError {
		t.Errorf("settings error = %v", err)
	}
}

func TestInvalidJSON(t *testing.T) {
	_, u := serve(t, map[string]reply{"GET /json/monitored": {body: "<html>maintenance</html>", ctype: "text/html"}})
	_, err := newClient(u, "").Monitored(context.Background(), "")
	if err == nil || !strings.Contains(err.Error(), "not JSON") {
		t.Errorf("error = %v", err)
	}
}

func TestInvalidUUIDNeverCalls(t *testing.T) {
	c := newClient(noCall(t), "KEY")
	ctx := context.Background()
	for _, bad := range []string{"", "nope", monitorUUID + "0", "../json/settings"} {
		if _, err := c.Changes(ctx, bad); err == nil {
			t.Errorf("Changes(%q) accepted", bad)
		}
		if _, err := c.MonitorSettings(ctx, bad); err == nil {
			t.Errorf("MonitorSettings(%q) accepted", bad)
		}
		if _, err := c.UpdateMonitor(ctx, bad, MonitorParams{Frequency: "daily"}); err == nil {
			t.Errorf("UpdateMonitor(%q) accepted", bad)
		}
		if err := c.StartMonitor(ctx, bad); err == nil {
			t.Errorf("StartMonitor(%q) accepted", bad)
		}
		if err := c.StopMonitor(ctx, bad); err == nil {
			t.Errorf("StopMonitor(%q) accepted", bad)
		}
	}
}

func TestMonitorMinimalBody(t *testing.T) {
	s, u := serve(t, map[string]reply{"POST /monitor": {fixture: "monitor_response.txt", ctype: uuidText}})
	id, err := newClient(u, "").Monitor(context.Background(), MonitorParams{
		Capture:   &CaptureSettings{URL: " https://example.org/login "},
		Frequency: "0 */6 * * *",
	})
	if err != nil {
		t.Fatal(err)
	}
	if id != monitorUUID {
		t.Errorf("UUID = %q", id)
	}
	body := postedBody(t, s)
	if got := keys(body); !slices.Equal(got, []string{"capture_settings", "frequency"}) {
		t.Errorf("keys = %v; empty fields must be left out", got)
	}
	cs, _ := body["capture_settings"].(map[string]any)
	if !slices.Equal(keys(cs), []string{"listing", "url"}) || cs["url"] != "https://example.org/login" || cs["listing"] != false {
		t.Errorf("capture_settings = %v", cs)
	}
	if body["frequency"] != "0 */6 * * *" {
		t.Errorf("frequency = %v", body["frequency"])
	}
}

func TestMonitorFullBody(t *testing.T) {
	s, u := serve(t, map[string]reply{
		"GET /json/settings": {fixture: "settings.json"},
		"POST /monitor":      {fixture: "monitor_response.txt", ctype: uuidText},
	})
	yes, no := true, false
	expire := clock.Add(30 * 24 * time.Hour)
	_, err := newClient(u, "").Monitor(context.Background(), MonitorParams{
		Capture: &CaptureSettings{
			URL:               "https://example.org/login",
			UserAgent:         "Mozilla/5.0 (X11; Linux x86_64)",
			Browser:           "Firefox",
			DeviceName:        "Desktop Firefox",
			Referer:           "https://example.com/",
			Headers:           map[string]string{"Accept-Language": "fr-FR"},
			JavaScriptEnabled: &no,
			AllowTracking:     &yes,
		},
		Frequency:         "Daily",
		ExpireAt:          expire,
		Collection:        "brand-watch",
		NotificationEmail: "analyst@example.org",
	})
	if err != nil {
		t.Fatal(err)
	}
	body := postedBody(t, s)
	if got, want := keys(body), []string{"capture_settings", "collection", "expire_at", "frequency", "notification"}; !slices.Equal(got, want) {
		t.Errorf("keys = %v, want %v", got, want)
	}
	if body["frequency"] != "daily" || body["collection"] != "brand-watch" || body["expire_at"] != float64(expire.Unix()) {
		t.Errorf("body = %v", body)
	}
	if n, _ := body["notification"].(map[string]any); n["email"] != "analyst@example.org" {
		t.Errorf("notification = %v", body["notification"])
	}
	wantCS := map[string]any{
		"url":                 "https://example.org/login",
		"user_agent":          "Mozilla/5.0 (X11; Linux x86_64)",
		"browser":             "firefox",
		"device_name":         "Desktop Firefox",
		"referer":             "https://example.com/",
		"headers":             map[string]any{"Accept-Language": "fr-FR"},
		"java_script_enabled": false,
		"allow_tracking":      true,
		"listing":             false,
	}
	if cs := body["capture_settings"]; !reflect.DeepEqual(cs, wantCS) {
		t.Errorf("capture_settings = %v", cs)
	}
}

func TestMonitorNeverExpireAndQuotedUUID(t *testing.T) {
	s, u := serve(t, map[string]reply{"POST /monitor": {body: `"` + strings.ToUpper(monitorUUID) + `"`}})
	id, err := newClient(u, "").Monitor(context.Background(), MonitorParams{
		Capture:     &CaptureSettings{URL: "http://example.com/"},
		Frequency:   "*/30 * * * *",
		NeverExpire: true,
	})
	if err != nil || id != monitorUUID {
		t.Fatalf("Monitor = %q, %v", id, err)
	}
	body := postedBody(t, s)
	if body["never_expire"] != true || body["expire_at"] != nil {
		t.Errorf("body = %v", body)
	}
}

func TestMonitorListingIsAlwaysFalse(t *testing.T) {
	s, u := serve(t, map[string]reply{"POST /monitor": {fixture: "monitor_response.txt", ctype: uuidText}})
	yes := true
	_, err := newClient(u, "").Monitor(context.Background(), MonitorParams{
		Capture:   &CaptureSettings{URL: "https://example.org/", Listing: &yes},
		Frequency: "0 * * * *",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cs, _ := postedBody(t, s)["capture_settings"].(map[string]any); cs["listing"] != false {
		t.Errorf("capture_settings.listing = %v, want false", cs["listing"])
	}
}

func TestEntryDatesPassThrough(t *testing.T) {
	_, u := serve(t, map[string]reply{"GET /json/expired": {body: `[{"uuid": "` + monitorUUID + `", "last_capture": 1798761600.0, "number_captures": 1}]`}})
	exp, err := newClient(u, "").Expired(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(exp) != 1 || string(exp[0].LastCapture) != "1798761600.0" {
		t.Errorf("expired = %+v", exp)
	}
}

func TestMonitorValidationNeverCalls(t *testing.T) {
	c := newClient(noCall(t), "KEY")
	target := &CaptureSettings{URL: "https://example.org/"}
	cases := []struct {
		name string
		p    MonitorParams
	}{
		{"no capture settings", MonitorParams{Frequency: "daily"}},
		{"no url", MonitorParams{Capture: &CaptureSettings{UserAgent: "Mozilla/5.0"}, Frequency: "daily"}},
		{"ftp url", MonitorParams{Capture: &CaptureSettings{URL: "ftp://example.org/"}, Frequency: "daily"}},
		{"url without scheme", MonitorParams{Capture: &CaptureSettings{URL: "example.org"}, Frequency: "daily"}},
		{"url with a space", MonitorParams{Capture: &CaptureSettings{URL: "https://example.org/a b"}, Frequency: "daily"}},
		{"no frequency", MonitorParams{Capture: target}},
		{"unknown frequency", MonitorParams{Capture: target, Frequency: "weekly"}},
		{"6-field cron", MonitorParams{Capture: target, Frequency: "0 0 * * * *"}},
		{"cron with a quote", MonitorParams{Capture: target, Frequency: "0 0 * * 'x'"}},
		{"expire_at and never_expire", MonitorParams{Capture: target, Frequency: "daily", ExpireAt: clock.Add(time.Hour), NeverExpire: true}},
		{"expire_at in the past", MonitorParams{Capture: target, Frequency: "daily", ExpireAt: clock.Add(-time.Minute)}},
		{"expire_at now", MonitorParams{Capture: target, Frequency: "daily", ExpireAt: clock}},
		{"browser", MonitorParams{Capture: &CaptureSettings{URL: "https://example.org/", Browser: "edge"}, Frequency: "daily"}},
		{"header name", MonitorParams{Capture: &CaptureSettings{URL: "https://example.org/", Headers: map[string]string{"Bad Header": "x"}}, Frequency: "daily"}},
		{"header value", MonitorParams{Capture: &CaptureSettings{URL: "https://example.org/", Headers: map[string]string{"X-Test": "a\nb"}}, Frequency: "daily"}},
		{"user agent", MonitorParams{Capture: &CaptureSettings{URL: "https://example.org/", UserAgent: "a\r\nb"}, Frequency: "daily"}},
		{"named email", MonitorParams{Capture: target, Frequency: "daily", NotificationEmail: "Analyst <analyst@example.org>"}},
		{"not an email", MonitorParams{Capture: target, Frequency: "daily", NotificationEmail: "analyst"}},
		{"collection with a slash", MonitorParams{Capture: target, Frequency: "daily", Collection: "a/b"}},
	}
	for _, tc := range cases {
		if _, err := c.Monitor(context.Background(), tc.p); err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
	}
}

func TestMonitorBelowMinFrequency(t *testing.T) {
	s, u := serve(t, map[string]reply{"GET /json/settings": {body: `{"min_frequency": 7200, "max_captures": 10, "force_expire": true}`}})
	_, err := newClient(u, "").Monitor(context.Background(), MonitorParams{
		Capture:   &CaptureSettings{URL: "https://example.org/"},
		Frequency: "hourly",
	})
	if err == nil || !strings.Contains(err.Error(), "min_frequency") {
		t.Errorf("error = %v", err)
	}
	if n := len(s.got()); n != 1 {
		t.Errorf("%d requests; nothing must be posted", n)
	}
}

func TestMonitorWithoutInstanceSettingsStillPosts(t *testing.T) {
	s, u := serve(t, map[string]reply{
		"GET /json/settings": {status: http.StatusInternalServerError, body: "{}"},
		"POST /monitor":      {fixture: "monitor_response.txt", ctype: uuidText},
	})
	id, err := newClient(u, "").Monitor(context.Background(), MonitorParams{
		Capture:   &CaptureSettings{URL: "https://example.org/"},
		Frequency: "hourly",
	})
	if err != nil || id != monitorUUID {
		t.Fatalf("Monitor = %q, %v", id, err)
	}
	if n := len(s.got()); n != 2 {
		t.Errorf("%d requests, want 2", n)
	}
}

func TestMonitorRejectedByTheService(t *testing.T) {
	_, u := serve(t, map[string]reply{"POST /monitor": {status: http.StatusForbidden, fixture: "monitor_time_error.json"}})
	_, err := newClient(u, "").Monitor(context.Background(), MonitorParams{
		Capture:   &CaptureSettings{URL: "https://example.org/"},
		Frequency: "0 * * * *",
	})
	var ae *APIError
	if !errors.As(err, &ae) || ae.StatusCode != http.StatusForbidden || !strings.Contains(err.Error(), "expire at is in the past") {
		t.Errorf("error = %v", err)
	}
}

func TestMonitorAnswerIsNotAUUID(t *testing.T) {
	_, u := serve(t, map[string]reply{"POST /monitor": {body: "<p>Internal Server Error</p>", ctype: "text/html"}})
	_, err := newClient(u, "").Monitor(context.Background(), MonitorParams{
		Capture:   &CaptureSettings{URL: "https://example.org/"},
		Frequency: "0 * * * *",
	})
	if err == nil || !strings.Contains(err.Error(), "not a monitor UUID") {
		t.Errorf("error = %v", err)
	}
}

func TestUpdateKeepsTheCollection(t *testing.T) {
	s, u := serve(t, map[string]reply{
		"GET /json/settings":                   {fixture: "settings.json"},
		"GET /settings_monitor/" + monitorUUID: {fixture: "settings_monitor.json"},
		"POST /update_monitor/" + monitorUUID:  {fixture: "monitor_response.txt", ctype: uuidText},
	})
	id, err := newClient(u, "KEY").UpdateMonitor(context.Background(), monitorUUID, MonitorParams{Frequency: "daily"})
	if err != nil || id != monitorUUID {
		t.Fatalf("UpdateMonitor = %q, %v", id, err)
	}
	body := postedBody(t, s)
	if got := keys(body); !slices.Equal(got, []string{"collection", "frequency"}) {
		t.Errorf("keys = %v", got)
	}
	if body["collection"] != "brand-watch" || body["frequency"] != "daily" {
		t.Errorf("body = %v", body)
	}
	for _, h := range s.got() {
		if h.method == http.MethodPost && h.header.Get("Authorization") != "KEY" {
			t.Errorf("update sent Authorization %q", h.header.Get("Authorization"))
		}
	}
}

func TestUpdateWithACollectionReadsNothing(t *testing.T) {
	s, u := serve(t, map[string]reply{"POST /update_monitor/" + monitorUUID: {body: monitorUUID, ctype: uuidText}})
	_, err := newClient(u, "KEY").UpdateMonitor(context.Background(), monitorUUID, MonitorParams{
		Capture:    &CaptureSettings{URL: "https://example.org/new"},
		Collection: "phishing-kits",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := keys(postedBody(t, s)); !slices.Equal(got, []string{"capture_settings", "collection"}) {
		t.Errorf("keys = %v", got)
	}
	if n := len(s.got()); n != 1 {
		t.Errorf("%d requests, want 1", n)
	}
}

func TestUpdateRejectedByTheService(t *testing.T) {
	_, u := serve(t, map[string]reply{"POST /update_monitor/" + unknownUUID: {status: http.StatusInternalServerError, body: `{"message": "Monitoring UUID unknown"}`}})
	_, err := newClient(u, "KEY").UpdateMonitor(context.Background(), unknownUUID, MonitorParams{Collection: "brand-watch"})
	var ae *APIError
	if !errors.As(err, &ae) || ae.StatusCode != http.StatusInternalServerError {
		t.Errorf("error = %v", err)
	}
}

func TestUpdateNothingNeverCalls(t *testing.T) {
	if _, err := newClient(noCall(t), "KEY").UpdateMonitor(context.Background(), monitorUUID, MonitorParams{}); err == nil {
		t.Error("an empty update was accepted")
	}
}

func TestEffectsNeedAKeyAndNeverCallWithoutOne(t *testing.T) {
	c := newClient(noCall(t), "")
	ctx := context.Background()
	if _, err := c.UpdateMonitor(ctx, monitorUUID, MonitorParams{Frequency: "daily"}); !errors.Is(err, ErrNoToken) {
		t.Errorf("update error = %v", err)
	}
	if err := c.StartMonitor(ctx, monitorUUID); !errors.Is(err, ErrNoToken) {
		t.Errorf("start error = %v", err)
	}
	if err := c.StopMonitor(ctx, monitorUUID); !errors.Is(err, ErrNoToken) {
		t.Errorf("stop error = %v", err)
	}
}

func TestStartAndStop(t *testing.T) {
	s, u := serve(t, map[string]reply{
		"POST /start_monitor/" + monitorUUID: {body: "true\n"},
		"POST /stop_monitor/" + monitorUUID:  {body: "false\n"},
	})
	c := newClient(u, "KEY")
	ctx := context.Background()
	if err := c.StartMonitor(ctx, monitorUUID); err != nil {
		t.Errorf("start: %v", err)
	}
	if err := c.StopMonitor(ctx, monitorUUID); err == nil || !strings.Contains(err.Error(), "unexpected answer") {
		t.Errorf("stop answered false: %v", err)
	}
	for _, h := range s.got() {
		if h.header.Get("Authorization") != "KEY" || len(h.body) != 0 {
			t.Errorf("%s %s: Authorization %q, body %q", h.method, h.path, h.header.Get("Authorization"), h.body)
		}
	}
}
