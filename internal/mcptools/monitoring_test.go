package mcptools

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sebdraven/mcp-lookyloo/internal/monitoring"
)

const (
	monitorUUID     = "6f1c4a1e-3b5d-4c7a-9e2f-0a1b2c3d4e5f"
	monSettingsBody = `{"min_frequency": 30, "max_captures": 10, "force_expire": true}`
	captureUA       = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.6723.31 Safari/537.36"
)

var (
	testMonitoring = monitoring.New("http://127.0.0.1:1")
	monReadTools   = []string{"lk_mon_collections", "lk_mon_monitored", "lk_mon_expired", "lk_mon_changes", "lk_mon_settings", "lk_mon_monitor_settings"}
	monSubmitTools = []string{"lk_mon_monitor", "lk_mon_update", "lk_mon_start", "lk_mon_stop"}
)

// startMon is start with a fake Lookyloo Monitoring service; monToken is its key.
func startMon(t *testing.T, routes, monRoutes map[string]reply, monToken string, opts Options) (*env, *fake) {
	t.Helper()
	mf := newFake(t, monRoutes)
	srv := httptest.NewServer(mf)
	t.Cleanup(srv.Close)
	opts.Monitoring = monitoring.New(srv.URL, monitoring.WithTokenSource(monitoring.StaticToken(monToken)))
	return start(t, routes, "", opts), mf
}

func monPosted(t *testing.T, f *fake) map[string]any {
	t.Helper()
	for _, c := range f.requests() {
		if c.method != http.MethodPost {
			continue
		}
		var body map[string]any
		if err := json.Unmarshal(c.body, &body); err != nil {
			t.Fatalf("body %s: %v", c.body, err)
		}
		return body
	}
	t.Fatal("nothing was posted to the monitoring service")
	return nil
}

func TestGating_monitoringNeedsURLTest(t *testing.T) {
	for _, o := range []Options{{}, {AllowPush: true, AllowAdmin: true}, {ReadOnly: true}} {
		for _, tool := range registered(o) {
			if strings.HasPrefix(tool, "lk_mon_") {
				t.Errorf("%+v: %s registered without -monitoring-url", o, tool)
			}
		}
	}
	got := registered(Options{Monitoring: testMonitoring})
	for _, tool := range slices.Concat(monReadTools, monSubmitTools) {
		if !slices.Contains(got, tool) {
			t.Errorf("%s missing with -monitoring-url", tool)
		}
	}
}

func TestGating_monitoringReadOnlyTest(t *testing.T) {
	got := registered(Options{ReadOnly: true, AllowPush: true, AllowAdmin: true, Monitoring: testMonitoring})
	for _, tool := range monSubmitTools {
		if slices.Contains(got, tool) {
			t.Errorf("-read-only registered %s", tool)
		}
	}
	for _, tool := range monReadTools {
		if !slices.Contains(got, tool) {
			t.Errorf("-read-only dropped %s", tool)
		}
	}
}

func TestMonMonitorNeedsExactlyOneSource(t *testing.T) {
	e, mf := startMon(t, map[string]reply{}, map[string]reply{}, "", Options{})
	for _, args := range []map[string]any{
		{"frequency": "daily"},
		{"url": "https://example.org/", "capture_uuid": captureUUID, "frequency": "daily"},
	} {
		res := e.call(t, "lk_mon_monitor", args)
		if !res.IsError || !strings.Contains(text(res), "exactly one of url or capture_uuid") {
			t.Errorf("%v: %s", args, text(res))
		}
	}
	if n := len(e.fake.requests()) + len(mf.requests()); n != 0 {
		t.Errorf("%d HTTP requests", n)
	}
}

func TestMonMonitorURL(t *testing.T) {
	e, mf := startMon(t, map[string]reply{}, map[string]reply{
		"GET /json/settings": {body: monSettingsBody},
		"POST /monitor":      {body: monitorUUID, ctype: "text/html; charset=utf-8"},
	}, "", Options{})
	var out monitorOutput
	decode(t, e.call(t, "lk_mon_monitor", map[string]any{
		"url":          "https://example.org/login",
		"frequency":    "daily",
		"collection":   "brand-watch",
		"notification": "analyst@example.org",
		"expire_at":    "2099-01-01",
	}), &out)
	if out.MonitorUUID != monitorUUID || out.URL != "https://example.org/login" {
		t.Errorf("output = %+v", out)
	}
	body := monPosted(t, mf)
	if body["collection"] != "brand-watch" || body["expire_at"] != float64(time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC).Unix()) {
		t.Errorf("body = %v", body)
	}
	if n, _ := body["notification"].(map[string]any); n["email"] != "analyst@example.org" {
		t.Errorf("notification = %v", body["notification"])
	}
	if _, ok := body["never_expire"]; ok {
		t.Errorf("never_expire sent although false: %v", body)
	}
	if cs, _ := body["capture_settings"].(map[string]any); cs["listing"] != false {
		t.Errorf("capture_settings.listing = %v, want false", cs["listing"])
	}
}

func TestMonMonitorFromCapture(t *testing.T) {
	e, mf := startMon(t, map[string]reply{
		"GET /json/" + captureUUID + "/info": {fixture: "capture_info.json"},
	}, map[string]reply{
		"POST /monitor": {body: monitorUUID},
	}, "", Options{})
	var out monitorOutput
	decode(t, e.call(t, "lk_mon_monitor", map[string]any{"capture_uuid": captureUUID, "frequency": "0 */6 * * *"}), &out)
	if out.MonitorUUID != monitorUUID || out.URL != "https://example.com/" {
		t.Errorf("output = %+v", out)
	}
	cs, _ := monPosted(t, mf)["capture_settings"].(map[string]any)
	if cs["url"] != "https://example.com/" || cs["user_agent"] != captureUA {
		t.Errorf("capture_settings = %v; want the URL and user agent of the capture", cs)
	}
	if cs["listing"] != false {
		t.Errorf("capture_settings.listing = %v, want false", cs["listing"])
	}
}

func TestMonMonitorFromCaptureKeepsAGivenUserAgent(t *testing.T) {
	e, mf := startMon(t, map[string]reply{
		"GET /json/" + captureUUID + "/info": {fixture: "capture_info.json"},
	}, map[string]reply{
		"POST /monitor": {body: monitorUUID},
	}, "", Options{})
	res := e.call(t, "lk_mon_monitor", map[string]any{"capture_uuid": captureUUID, "frequency": "0 * * * *", "user_agent": "Mozilla/5.0 (X11; Linux x86_64)"})
	if res.IsError {
		t.Fatal(text(res))
	}
	cs, _ := monPosted(t, mf)["capture_settings"].(map[string]any)
	if cs["user_agent"] != "Mozilla/5.0 (X11; Linux x86_64)" {
		t.Errorf("user_agent = %v", cs["user_agent"])
	}
}

func TestMonMonitorFromUnknownCapture(t *testing.T) {
	e, mf := startMon(t, map[string]reply{
		"GET /json/" + unknownUUID + "/info": {fixture: "error_info_unknown.json"},
	}, map[string]reply{}, "", Options{})
	res := e.call(t, "lk_mon_monitor", map[string]any{"capture_uuid": unknownUUID, "frequency": "daily"})
	if !res.IsError {
		t.Errorf("an unknown capture was monitored: %s", text(res))
	}
	if n := len(mf.requests()); n != 0 {
		t.Errorf("%d requests to the monitoring service", n)
	}
}

func TestMonMonitorBadExpireAtNeverCalls(t *testing.T) {
	e, mf := startMon(t, map[string]reply{}, map[string]reply{}, "", Options{})
	for _, expire := range []string{"tomorrow", "2020-01-01", "01/02/2099"} {
		res := e.call(t, "lk_mon_monitor", map[string]any{"url": "https://example.org/", "frequency": "0 * * * *", "expire_at": expire})
		if !res.IsError {
			t.Errorf("expire_at %q accepted", expire)
		}
	}
	if n := len(mf.requests()); n != 0 {
		t.Errorf("%d requests to the monitoring service", n)
	}
}

func TestMonUpdateCaptureOptionsNeedURL(t *testing.T) {
	e, mf := startMon(t, map[string]reply{}, map[string]reply{}, "KEY", Options{})
	res := e.call(t, "lk_mon_update", map[string]any{"monitor_uuid": monitorUUID, "user_agent": "Mozilla/5.0"})
	if !res.IsError || !strings.Contains(text(res), "give url as well") {
		t.Errorf("result = %s", text(res))
	}
	if n := len(mf.requests()); n != 0 {
		t.Errorf("%d requests to the monitoring service", n)
	}
}

func TestMonMonitoredPage(t *testing.T) {
	e, _ := startMon(t, map[string]reply{}, map[string]reply{
		"GET /json/monitored/brand-watch": {body: `[{"uuid": "9b2e7c1d-4f3a-4e8b-a6d5-1c2b3a4d5e6f", "capture_settings": {"url": "https://example.org/login"}, "next_capture": 1798761600.0, "number_captures": 3}, {"uuid": "` + monitorUUID + `", "capture_settings": {"url": "https://example.com/"}, "next_capture": "Tue, 01 Dec 2026 12:00:00 GMT", "number_captures": 0}]`},
	}, "", Options{})
	var out monListOutput
	decode(t, e.call(t, "lk_mon_monitored", map[string]any{"collection": "brand-watch", "limit": 1}), &out)
	if out.Total != 2 || out.Count != 1 || !out.HasMore || out.NextOffset != 1 {
		t.Errorf("page = %+v", out.page)
	}
	if len(out.Monitors) != 1 || out.Monitors[0].MonitorUUID != monitorUUID || out.Monitors[0].URL != "https://example.com/" || out.Monitors[0].NextCapture != "Tue, 01 Dec 2026 12:00:00 GMT" {
		t.Errorf("monitors = %+v", out.Monitors)
	}
	if out.Monitors[0].LastCapture != nil {
		t.Errorf("last_capture = %v, want it left out", out.Monitors[0].LastCapture)
	}

	var next monListOutput
	decode(t, e.call(t, "lk_mon_monitored", map[string]any{"collection": "brand-watch", "offset": 1}), &next)
	if len(next.Monitors) != 1 || next.Monitors[0].NextCapture != float64(1798761600) {
		t.Errorf("a numeric next_capture did not pass through: %+v", next.Monitors)
	}
}

func TestMonStartAndStop(t *testing.T) {
	e, mf := startMon(t, map[string]reply{}, map[string]reply{
		"POST /start_monitor/" + monitorUUID: {body: "true"},
		"POST /stop_monitor/" + monitorUUID:  {body: `{"message": "` + monitorUUID + ` is already expired"}`},
	}, "KEY", Options{})
	var out monStateOutput
	decode(t, e.call(t, "lk_mon_start", map[string]any{"monitor_uuid": strings.ToUpper(monitorUUID)}), &out)
	if out.MonitorUUID != monitorUUID || !out.Monitored {
		t.Errorf("start = %+v", out)
	}
	res := e.call(t, "lk_mon_stop", map[string]any{"monitor_uuid": monitorUUID})
	if !res.IsError || !strings.Contains(text(res), "already expired") {
		t.Errorf("stop = %s", text(res))
	}
	for _, c := range mf.requests() {
		if c.header.Get("Authorization") != "KEY" {
			t.Errorf("%s %s: Authorization %q", c.method, c.path, c.header.Get("Authorization"))
		}
	}
}

func TestMonMonitorSettingsUnknownUUID(t *testing.T) {
	e, _ := startMon(t, map[string]reply{}, map[string]reply{
		"GET /settings_monitor/" + unknownUUID: {status: http.StatusInternalServerError, body: "<title>500 Internal Server Error</title>", ctype: "text/html"},
	}, "", Options{})
	res := e.call(t, "lk_mon_monitor_settings", map[string]any{"monitor_uuid": unknownUUID})
	if !res.IsError || !strings.Contains(text(res), "unknown monitor UUID") {
		t.Errorf("result = %s", text(res))
	}
}

func TestMonSettings(t *testing.T) {
	e, _ := startMon(t, map[string]reply{}, map[string]reply{"GET /json/settings": {body: monSettingsBody}}, "", Options{})
	var out monitoring.InstanceSettings
	decode(t, e.call(t, "lk_mon_settings", map[string]any{}), &out)
	if out != (monitoring.InstanceSettings{MinFrequency: 30, MaxCaptures: 10, ForceExpire: true}) {
		t.Errorf("settings = %+v", out)
	}
}
