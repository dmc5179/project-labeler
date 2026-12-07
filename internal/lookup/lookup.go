// Package lookup resolves the label value for a user from an identity source.
package lookup

import (
	"context"
	"errors"
)

// ErrNotFound means the identity source answered, but the user or the
// attribute does not exist. Callers apply the default label value.
// Any other error means the source could not be asked (network, auth, 5xx);
// callers keep the current label and retry.
var ErrNotFound = errors.New("user or attribute not found")

// Lookup returns the raw (un-normalized) attribute value for a username.
type Lookup interface {
	Lookup(ctx context.Context, username string) (string, error)
	// Name identifies the source in logs and the source annotation.
	Name() string
}

// Static always reports "not found", so every namespace receives the
// controller's default value. It is the initial mode until Keycloak
// integration is enabled.
type Static struct{}

func (Static) Lookup(context.Context, string) (string, error) { return "", ErrNotFound }
func (Static) Name() string                                   { return "static" }
