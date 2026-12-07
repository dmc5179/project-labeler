package lookup

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// fakeKeycloak serves the token and user-search endpoints used by Keycloak.
func fakeKeycloak(t *testing.T, users []kcUser, tokenCalls *int32, rejectFirstSearch bool) *httptest.Server {
	t.Helper()
	var searches int32
	mux := http.NewServeMux()
	mux.HandleFunc("/realms/devs/protocol/openid-connect/token", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(tokenCalls, 1)
		if err := r.ParseForm(); err != nil || r.Form.Get("grant_type") != "client_credentials" ||
			r.Form.Get("client_id") != "project-labeler" || r.Form.Get("client_secret") != "s3cret" {
			http.Error(w, "bad client", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 300})
	})
	mux.HandleFunc("/admin/realms/devs/users", func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&searches, 1)
		if r.Header.Get("Authorization") != "Bearer tok" || (rejectFirstSearch && n == 1) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Query().Get("exact") != "true" || r.URL.Query().Get("briefRepresentation") != "false" {
			t.Errorf("unexpected query %s", r.URL.RawQuery)
		}
		_ = json.NewEncoder(w).Encode(users)
	})
	return httptest.NewServer(mux)
}

func newTestKeycloak(t *testing.T, base, match string) *Keycloak {
	t.Helper()
	k, err := NewKeycloak(KeycloakConfig{
		BaseURL: base, Realm: "devs", ClientID: "project-labeler", ClientSecret: "s3cret", // test-only fixture,
		Attribute: "project", MatchField: match,
	})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestKeycloakLookup(t *testing.T) {
	users := []kcUser{
		{Username: "bobby", Attributes: map[string][]string{"project": {"wrong"}}}, // partial match must be ignored
		{Username: "bob", Email: "bob@example.com", Attributes: map[string][]string{"project": {"PROJECT-42"}}},
		{Username: "carol", Attributes: map[string][]string{"other": {"x"}}},
	}
	var tokenCalls int32
	srv := fakeKeycloak(t, users, &tokenCalls, false)
	defer srv.Close()
	ctx := context.Background()

	k := newTestKeycloak(t, srv.URL, "username")
	if got, err := k.Lookup(ctx, "Bob"); err != nil || got != "PROJECT-42" {
		t.Fatalf("Lookup(Bob) = %q, %v; want PROJECT-42", got, err)
	}
	if _, err := k.Lookup(ctx, "carol"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing attribute: want ErrNotFound, got %v", err)
	}
	if _, err := k.Lookup(ctx, "dave"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing user: want ErrNotFound, got %v", err)
	}
	if tokenCalls != 1 {
		t.Fatalf("token should be cached, got %d token calls", tokenCalls)
	}

	ke := newTestKeycloak(t, srv.URL, "email")
	if got, err := ke.Lookup(ctx, "bob@example.com"); err != nil || got != "PROJECT-42" {
		t.Fatalf("email match = %q, %v", got, err)
	}
}

func TestKeycloakRefreshesTokenOn401(t *testing.T) {
	var tokenCalls int32
	srv := fakeKeycloak(t, []kcUser{{Username: "bob", Attributes: map[string][]string{"project": {"a1"}}}}, &tokenCalls, true)
	defer srv.Close()

	k := newTestKeycloak(t, srv.URL, "username")
	if got, err := k.Lookup(context.Background(), "bob"); err != nil || got != "a1" {
		t.Fatalf("Lookup = %q, %v", got, err)
	}
	if tokenCalls != 2 {
		t.Fatalf("want a token refresh after 401, got %d token calls", tokenCalls)
	}
}

func TestKeycloakUnavailableIsNotNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	k := newTestKeycloak(t, srv.URL, "username")
	_, err := k.Lookup(context.Background(), "bob")
	if err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("outage must be a retryable error, got %v", err)
	}
}

func TestNewKeycloakValidation(t *testing.T) {
	if _, err := NewKeycloak(KeycloakConfig{}); err == nil {
		t.Fatal("empty config should fail")
	}
	if _, err := NewKeycloak(KeycloakConfig{BaseURL: "https://x", Realm: "r", ClientID: "c", ClientSecret: "s",
		Attribute: "a", MatchField: "phone"}); err == nil {
		t.Fatal("bad match field should fail")
	}
}

func TestKeycloakDisabledAndAmbiguousUsersAreNotFound(t *testing.T) {
	disabled := false
	users := []kcUser{
		{Username: "dave", Enabled: &disabled, Attributes: map[string][]string{"project": {"team-d"}}},
		{Username: "erin1", Email: "shared@example.com", Attributes: map[string][]string{"project": {"team-1"}}},
		{Username: "erin2", Email: "Shared@example.com", Attributes: map[string][]string{"project": {"team-2"}}},
	}
	var tokenCalls int32
	srv := fakeKeycloak(t, users, &tokenCalls, false)
	defer srv.Close()

	if v, err := newTestKeycloak(t, srv.URL, "username").Lookup(context.Background(), "dave"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("disabled user: got %q, %v; want ErrNotFound", v, err)
	}
	if v, err := newTestKeycloak(t, srv.URL, "email").Lookup(context.Background(), "shared@example.com"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ambiguous email: got %q, %v; want ErrNotFound", v, err)
	}
}

func TestNewKeycloakRequiresHTTPSExceptLoopback(t *testing.T) {
	cfg := func(u string) KeycloakConfig {
		return KeycloakConfig{BaseURL: u, Realm: "r", ClientID: "c", ClientSecret: "s", Attribute: "a"}
	}
	for _, u := range []string{"http://keycloak.example.com", "ftp://keycloak.example.com", "keycloak.example.com", "http://10.0.0.1:8080"} {
		if _, err := NewKeycloak(cfg(u)); err == nil {
			t.Errorf("%s: want error", u)
		}
	}
	for _, u := range []string{"https://keycloak.example.com", "http://localhost:8080", "http://127.0.0.1:1234", "http://[::1]:8080"} {
		if _, err := NewKeycloak(cfg(u)); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
}
