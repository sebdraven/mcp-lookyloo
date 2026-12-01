package monitoring

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
)

// TestAuth_monitoringResolverTest replays run monitoringResolverTest of spec/auth.qnt: no keychain, a failed get_token is retried, only a key is cached.
func TestAuth_monitoringResolverTest(t *testing.T) {
	outcomes := []bool{false, true, false}
	calls := 0
	env := map[string]string{EnvUsername: "analyst", EnvPassword: "s3cret"}
	r := &Resolver{
		getenv: func(k string) string { return env[k] },
		getToken: func(_ context.Context, user, pass string) (string, error) {
			ok := outcomes[min(calls, len(outcomes)-1)]
			calls++
			if user != "analyst" || pass != "s3cret" {
				t.Errorf("get_token(%q, %q)", user, pass)
			}
			if !ok {
				return "", errors.New("dial tcp: connection refused")
			}
			return "FETCHED", nil
		},
	}
	ctx := context.Background()

	if _, err := r.Token(ctx); !errors.Is(err, ErrNoToken) || calls != 1 {
		t.Fatalf("first call: %v after %d get_token calls", err, calls)
	}
	for i := range 2 {
		tok, err := r.Token(ctx)
		if err != nil || tok != "FETCHED" {
			t.Fatalf("call %d: %q, %v", i+2, tok, err)
		}
	}
	if calls != 2 {
		t.Errorf("%d get_token calls, want 2: the failure is retried once, the key is then cached", calls)
	}
}

func TestAuth_monitoringEnvWins(t *testing.T) {
	env := map[string]string{EnvAPIKey: " ENV ", EnvUsername: "analyst", EnvPassword: "s3cret"}
	r := &Resolver{
		getenv: func(k string) string { return env[k] },
		getToken: func(context.Context, string, string) (string, error) {
			t.Error("get_token was called although the key is in the environment")
			return "", nil
		},
	}
	if tok, err := r.Token(context.Background()); err != nil || tok != "ENV" {
		t.Errorf("Token = %q, %v", tok, err)
	}
}

func TestResolverWithoutAnySource(t *testing.T) {
	r := &Resolver{getenv: func(string) string { return "" }}
	if _, err := r.Token(context.Background()); !errors.Is(err, ErrNoToken) || !strings.Contains(err.Error(), EnvAPIKey) {
		t.Errorf("error = %v", err)
	}
}

func TestStaticTokenEmptyIsNoToken(t *testing.T) {
	if _, err := StaticToken("").Token(context.Background()); !errors.Is(err, ErrNoToken) {
		t.Errorf("error = %v", err)
	}
}

func TestGetTokenPostsCredentialsWithoutAuthorization(t *testing.T) {
	s, u := serve(t, map[string]reply{"POST /json/get_token": {fixture: "get_token.json"}})
	key, err := New(u, WithTokenSource(StaticToken("OTHER"))).GetToken(context.Background(), "analyst", "s3cret")
	if err != nil || key != "synthetic-key-for-tests" {
		t.Fatalf("GetToken = %q, %v", key, err)
	}
	h := s.got()[0]
	if got := h.header.Get("Authorization"); got != "" {
		t.Errorf("get_token sent Authorization %q", got)
	}
	var body map[string]string
	if err := json.Unmarshal(h.body, &body); err != nil || body["username"] != "analyst" || body["password"] != "s3cret" || len(body) != 2 {
		t.Errorf("body = %s", h.body)
	}
}

func TestGetTokenRejected(t *testing.T) {
	_, u := serve(t, map[string]reply{"POST /json/get_token": {status: http.StatusUnauthorized, fixture: "get_token_invalid.json"}})
	_, err := New(u).GetToken(context.Background(), "analyst", "wrong-password")
	var ae *APIError
	if !errors.As(err, &ae) || ae.StatusCode != http.StatusUnauthorized {
		t.Fatalf("error = %v", err)
	}
	if strings.Contains(err.Error(), "wrong-password") {
		t.Errorf("the error leaks the password: %v", err)
	}
}

func TestGetTokenValidatesBeforeCalling(t *testing.T) {
	c := New(noCall(t))
	for _, creds := range [][2]string{{"", "s3cret"}, {"analyst", ""}} {
		if _, err := c.GetToken(context.Background(), creds[0], creds[1]); err == nil {
			t.Errorf("GetToken(%q, %q) accepted", creds[0], creds[1])
		}
	}
}

func TestDefaultResolverFetchesTheKeyOnce(t *testing.T) {
	t.Setenv(EnvAPIKey, "")
	t.Setenv(EnvUsername, "analyst")
	t.Setenv(EnvPassword, "s3cret")
	s, u := serve(t, map[string]reply{
		"POST /json/get_token":               {fixture: "get_token.json"},
		"POST /start_monitor/" + monitorUUID: {body: "true"},
	})
	c := New(u)
	for range 2 {
		if err := c.StartMonitor(context.Background(), monitorUUID); err != nil {
			t.Fatal(err)
		}
	}
	hits := s.got()
	if len(hits) != 3 || hits[0].path != "/json/get_token" {
		t.Fatalf("requests = %+v", hits)
	}
	for _, h := range hits[1:] {
		if got := h.header.Get("Authorization"); got != "synthetic-key-for-tests" {
			t.Errorf("start_monitor sent Authorization %q", got)
		}
	}
}
