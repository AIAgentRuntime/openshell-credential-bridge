// Package backend defines the read-only boundary between Vault and resolution.
package backend

import (
	"context"
	"errors"
)

var (
	ErrForbidden       = errors.New("vault permission denied")
	ErrNotFound        = errors.New("credential not found")
	ErrTransient       = errors.New("vault temporarily unavailable")
	ErrUnauthenticated = errors.New("vault authentication failed")
	ErrInvalidData     = errors.New("credential is not a nonempty string")
	ErrTLS             = errors.New("vault tls verification failed")
	ErrUnavailable     = errors.New("vault request failed")
)

// Reader returns a KV v2 object's current top-level fields. It never writes.
type Reader interface {
	Read(context.Context, string, string) (map[string]any, error)
}

// Reference identifies a top-level field; namespace and identity are instance-wide.
type Reference struct {
	Mount string
	Path  string
	Key   string
}

// Prefix allows descendants of a logical KV directory on exactly one mount.
// Config requires the trailing slash so similarly named directories do not match.
type Prefix struct {
	Mount  string `yaml:"mount"`
	Prefix string `yaml:"prefix"`
}
