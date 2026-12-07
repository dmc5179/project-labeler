//go:build e2e

// End-to-end test of internal/lookup.Keycloak against a real Keycloak started
// by test/e2e/keycloak.sh (local podman). Skipped unless KC_URL is set.
package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dmc5179/project-labeler/internal/lookup"
)

func requiredEnv(t *testing.T, key string) string {
	t.Helper()
	v := os.Getenv(key)
	if v == "" {
		t.Skipf("%s not set; run via test/e2e/keycloak.sh", key)
	}
	return v
}

func readSecret(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read client secret from %s: %v", path, err)
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		t.Fatalf("client secret in %s is empty", path)
	}
	return s
}

func newLookup(t *testing.T, kcURL, realm, clientID, secret string) *lookup.Keycloak {
	t.Helper()
	k, err := lookup.NewKeycloak(lookup.KeycloakConfig{
		BaseURL:      kcURL,
		Realm:        realm,
		ClientID:     clientID,
		ClientSecret: secret,
		Attribute:    "project",
		Timeout:      15 * time.Second,
	})
	if err != nil {
		t.Fatalf("lookup.NewKeycloak: %v", err)
	}
	return k
}

func TestKeycloakE2E(t *testing.T) {
	kcURL := requiredEnv(t, "KC_URL")
	realm := requiredEnv(t, "KC_REALM")
	clientID := requiredEnv(t, "KC_CLIENT_ID")
	secretFile := requiredEnv(t, "KC_SECRET_FILE")
	secret := readSecret(t, secretFile)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	k := newLookup(t, kcURL, realm, clientID, secret)

	// (1) bob -> PROJECT-42
	t.Run("bob returns configured attribute value", func(t *testing.T) {
		got, err := k.Lookup(ctx, "bob")
		if err != nil {
			t.Fatalf("Lookup(bob): %v", err)
		}
		if got != "PROJECT-42" {
			t.Fatalf("Lookup(bob) = %q, want %q", got, "PROJECT-42")
		}
	})

	// (2) BOB (case) -> PROJECT-42
	t.Run("BOB matches case-insensitively", func(t *testing.T) {
		got, err := k.Lookup(ctx, "BOB")
		if err != nil {
			t.Fatalf("Lookup(BOB): %v", err)
		}
		if got != "PROJECT-42" {
			t.Fatalf("Lookup(BOB) = %q, want %q", got, "PROJECT-42")
		}
	})

	// (3) carol (exists, no attribute) -> ErrNotFound
	t.Run("carol without attribute returns ErrNotFound", func(t *testing.T) {
		if _, err := k.Lookup(ctx, "carol"); !errors.Is(err, lookup.ErrNotFound) {
			t.Fatalf("Lookup(carol) error = %v, want ErrNotFound", err)
		}
	})

	// (4) dave (missing user) -> ErrNotFound
	t.Run("dave missing user returns ErrNotFound", func(t *testing.T) {
		if _, err := k.Lookup(ctx, "dave"); !errors.Is(err, lookup.ErrNotFound) {
			t.Fatalf("Lookup(dave) error = %v, want ErrNotFound", err)
		}
	})

	// (5) wrong client secret -> error that is NOT ErrNotFound
	t.Run("wrong client secret is not ErrNotFound", func(t *testing.T) {
		bad := newLookup(t, kcURL, realm, clientID, "definitely-not-the-secret")
		_, err := bad.Lookup(ctx, "bob")
		if err == nil {
			t.Fatal("Lookup with wrong secret succeeded, want error")
		}
		if errors.Is(err, lookup.ErrNotFound) {
			t.Fatalf("wrong secret must not surface as ErrNotFound (would apply the default label); got %v", err)
		}
	})

	// (6) least privilege: view-users must not allow client listing
	t.Run("service account cannot list clients (403)", func(t *testing.T) {
		form := url.Values{
			"grant_type":    {"client_credentials"},
			"client_id":     {clientID},
			"client_secret": {secret},
		}
		tokenURL := fmt.Sprintf("%s/realms/%s/protocol/openid-connect/token", kcURL, realm)
		resp, err := http.PostForm(tokenURL, form)
		if err != nil {
			t.Fatalf("token request: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("token request: HTTP %d", resp.StatusCode)
		}
		var tok struct {
			AccessToken string `json:"access_token"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil {
			t.Fatalf("decode token response: %v", err)
		}
		if tok.AccessToken == "" {
			t.Fatal("token response has no access_token")
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet,
			fmt.Sprintf("%s/admin/realms/%s/clients", kcURL, realm), nil)
		if err != nil {
			t.Fatalf("build clients request: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
		clientsResp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("clients request: %v", err)
		}
		defer clientsResp.Body.Close()
		_, _ = io.Copy(io.Discard, clientsResp.Body)
		if clientsResp.StatusCode != http.StatusForbidden {
			t.Fatalf("GET /admin/realms/%s/clients with view-users token: HTTP %d, want 403",
				realm, clientsResp.StatusCode)
		}
	})
}
