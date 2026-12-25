// Package backend defines the read-only boundary between Vault and resolution.
package backend

import (
	"context"
	"errors"
)

var (
	ErrForbidden         = errors.New("vault permission denied")
	ErrFieldMissing      = errors.New("credential field missing")
	ErrNotFound          = errors.New("credential not found")
	ErrTransient         = errors.New("vault temporarily unavailable")
	ErrUnauthenticated   = errors.New("vault authentication failed")
	ErrInvalidData       = errors.New("credential is not a nonempty string")
	ErrResourceExhausted = errors.New("credential response budget exhausted")
	ErrTLS               = errors.New("vault tls verification failed")
	ErrUnavailable       = errors.New("vault request failed")
)

// Reader returns a KV v2 object's current top-level fields. It never writes.
type Reader interface {
	Read(context.Context, string, string) (map[string]any, error)
}

// FieldReader optionally reads one exact field. Resolver uses it for mounted
// one-field-per-file sources so an unrelated field cannot affect the request.
type FieldReader interface {
	ReadField(context.Context, Reference) (string, error)
}

// FieldSizer reports the current byte size without reading field contents.
type FieldSizer interface {
	FieldSize(context.Context, Reference) (int64, error)
}

// Reference identifies a top-level field; namespace and identity are instance-wide.
type Reference struct {
	Mount string
	Path  string
	Key   string
}

// ReadDiagnostic preserves only a bounded HTTP status alongside a sanitized cause.
// Its cause must be a public backend category, never an SDK error.
type ReadDiagnostic struct {
	cause  error
	status int
}

func (e *ReadDiagnostic) Error() string { return e.cause.Error() }
func (e *ReadDiagnostic) Unwrap() error { return e.cause }
func WithReadStatus(cause error, status int) error {
	if status < 100 || status > 599 {
		return cause
	}
	return &ReadDiagnostic{cause: cause, status: status}
}
func ReadStatus(err error) int {
	var detail *ReadDiagnostic
	if errors.As(err, &detail) {
		return detail.status
	}
	return 0
}
