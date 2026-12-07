package lookup

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// KeycloakConfig configures lookups against the Keycloak Admin REST API.
//
// The client must be a confidential client with "Service accounts roles"
// enabled and only the realm-management "view-users" role assigned.
type KeycloakConfig struct {
	// BaseURL is the Keycloak server URL without the realm path,
	// for example https://keycloak.example.com (or .../auth on Keycloak < 17).
	BaseURL      string
	Realm        string
	ClientID     string
	ClientSecret string
	// Attribute is the user attribute to read, for example "project".
	Attribute string
	// MatchField selects how the OpenShift username is matched to a Keycloak
	// user: "username" (default) or "email". Use the claim that the cluster's
	// Authentication CR maps to the username (claimMappings.username.claim).
	MatchField string
	// CAFile optionally points at a PEM bundle used to verify Keycloak's TLS
	// certificate (added to the system pool).
	CAFile  string
	Timeout time.Duration
}

// Keycloak implements Lookup with the Keycloak Admin REST API.
type Keycloak struct {
	cfg  KeycloakConfig
	http *http.Client

	mu     sync.Mutex
	token  string
	expiry time.Time
}

// NewKeycloak validates the configuration and builds the HTTP client.
func NewKeycloak(cfg KeycloakConfig) (*Keycloak, error) {
	for name, v := range map[string]string{
		"base URL": cfg.BaseURL, "realm": cfg.Realm, "client ID": cfg.ClientID,
		"client secret": cfg.ClientSecret, "attribute": cfg.Attribute,
	} {
		if v == "" {
			return nil, fmt.Errorf("keycloak %s is required", name)
		}
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("keycloak base URL %q is not an absolute URL", cfg.BaseURL)
	}
	// The client secret and bearer tokens must not travel in cleartext.
	// Plain http is allowed only to loopback (local tests).
	if u.Scheme != "https" && (u.Scheme != "http" || !isLoopback(u.Hostname())) {
		return nil, fmt.Errorf("keycloak base URL must use https (http only for localhost), got %q", cfg.BaseURL)
	}
	if cfg.MatchField == "" {
		cfg.MatchField = "username"
	}
	if cfg.MatchField != "username" && cfg.MatchField != "email" {
		return nil, fmt.Errorf("keycloak match field must be username or email, got %q", cfg.MatchField)
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 10 * time.Second
	}

	tr := http.DefaultTransport.(*http.Transport).Clone()
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read keycloak CA file: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates found in %s", cfg.CAFile)
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &Keycloak{cfg: cfg, http: &http.Client{Transport: tr, Timeout: cfg.Timeout}}, nil
}

// Name implements Lookup.
func (k *Keycloak) Name() string { return "keycloak" }

type kcUser struct {
	Enabled    *bool               `json:"enabled"`
	Username   string              `json:"username"`
	Email      string              `json:"email"`
	Attributes map[string][]string `json:"attributes"`
}

// Lookup implements Lookup.
func (k *Keycloak) Lookup(ctx context.Context, username string) (string, error) {
	if username == "" {
		return "", ErrNotFound
	}
	users, err := k.searchUsers(ctx, username, true)
	if err != nil {
		return "", err
	}

	// exact=true is honoured by current Keycloak versions; still verify the
	// match locally so a partial match can never label the wrong user.
	var matches []kcUser
	for _, u := range users {
		candidate := u.Username
		if k.cfg.MatchField == "email" {
			candidate = u.Email
		}
		if strings.EqualFold(candidate, username) {
			matches = append(matches, u)
		}
	}
	switch {
	case len(matches) == 0:
		return "", ErrNotFound
	case len(matches) > 1:
		// For example duplicate emails when the realm allows them. Never
		// guess which identity is meant.
		return "", fmt.Errorf("%w: %d Keycloak users match %s %q", ErrNotFound, len(matches), k.cfg.MatchField, username)
	}
	u := matches[0]
	if u.Enabled != nil && !*u.Enabled {
		return "", fmt.Errorf("%w: Keycloak user %q is disabled", ErrNotFound, username)
	}
	vals := u.Attributes[k.cfg.Attribute]
	if len(vals) == 0 || strings.TrimSpace(vals[0]) == "" {
		return "", ErrNotFound
	}
	return vals[0], nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (k *Keycloak) searchUsers(ctx context.Context, username string, retryOnUnauthorized bool) ([]kcUser, error) {
	token, err := k.accessToken(ctx)
	if err != nil {
		return nil, err
	}

	q := url.Values{}
	q.Set(k.cfg.MatchField, username)
	q.Set("exact", "true")
	q.Set("briefRepresentation", "false") // include attributes
	u := fmt.Sprintf("%s/admin/realms/%s/users?%s", k.cfg.BaseURL, url.PathEscape(k.cfg.Realm), q.Encode())

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")

	resp, err := k.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("keycloak user search: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusUnauthorized && retryOnUnauthorized {
		k.invalidateToken() // token revoked or expired early; fetch a new one once
		return k.searchUsers(ctx, username, false)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("keycloak user search: HTTP %d: %s", resp.StatusCode, snippet(resp.Body))
	}

	var users []kcUser
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&users); err != nil {
		return nil, fmt.Errorf("decode keycloak users: %w", err)
	}
	return users, nil
}

// accessToken returns a cached client-credentials token, refreshing it 30s
// before expiry.
func (k *Keycloak) accessToken(ctx context.Context) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.token != "" && time.Now().Before(k.expiry) {
		return k.token, nil
	}

	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", k.cfg.ClientID)
	form.Set("client_secret", k.cfg.ClientSecret)
	u := fmt.Sprintf("%s/realms/%s/protocol/openid-connect/token", k.cfg.BaseURL, url.PathEscape(k.cfg.Realm))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := k.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("keycloak token request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("keycloak token request: HTTP %d: %s", resp.StatusCode, snippet(resp.Body))
	}

	var tok struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tok); err != nil {
		return "", fmt.Errorf("decode keycloak token: %w", err)
	}
	if tok.AccessToken == "" {
		return "", fmt.Errorf("keycloak token response has no access_token")
	}
	life := time.Duration(tok.ExpiresIn) * time.Second
	if life > time.Minute {
		life -= 30 * time.Second
	}
	k.token, k.expiry = tok.AccessToken, time.Now().Add(life)
	return k.token, nil
}

func (k *Keycloak) invalidateToken() {
	k.mu.Lock()
	k.token = ""
	k.mu.Unlock()
}

// snippet reads a short prefix of an error body for diagnostics. Keycloak
// error bodies do not contain credentials.
func snippet(r io.Reader) string {
	b, _ := io.ReadAll(io.LimitReader(r, 256))
	return strings.TrimSpace(string(b))
}
