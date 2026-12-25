package observe

import (
	"errors"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/hcv"
	"log/slog"
)

// SafeLabel accepts bounded identifier metadata, never arbitrary errors or locators.
func SafeLabel(value string) string {
	if value == "" || len(value) > 128 {
		return "redacted"
	}
	for _, c := range value {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' && c != '-' && c != '.' {
			return "redacted"
		}
	}
	return value
}

// ReadFailureAttrs reports fixed categories and actual HTTP status only.
func ReadFailureAttrs(err error) []slog.Attr {
	reason := "read_failed"
	switch {
	case errors.Is(err, backend.ErrFieldMissing):
		reason = "field_missing"
	case errors.Is(err, backend.ErrNotFound):
		reason = "document_not_found"
	case errors.Is(err, backend.ErrInvalidData):
		reason = "field_or_document_invalid"
	case errors.Is(err, backend.ErrForbidden):
		reason = "forbidden"
	case errors.Is(err, backend.ErrUnauthenticated):
		reason = "unauthenticated"
	case errors.Is(err, backend.ErrTLS):
		reason = "tls_failed"
	}
	attrs := []slog.Attr{slog.String("read_reason", reason)}
	if status := backend.ReadStatus(err); status != 0 {
		attrs = append(attrs, slog.Int("http_status", status))
	}
	return attrs
}

// ReferenceAttrs emits only canonical, bounded locator metadata, never values.
// Batch callers must use candidate names: a batch error does not identify a field.
func ReferenceAttrs(ref backend.Reference, candidate bool) []slog.Attr {
	mount, path, field := "redacted", "redacted", "redacted"
	if parsed, err := hcv.ParseReference("hcv:" + ref.Mount + "/data/" + ref.Path + "#" + ref.Key); err == nil && parsed == ref {
		if len(ref.Mount) <= 128 {
			mount = ref.Mount
		}
		if len(ref.Path) <= 1024 {
			path = ref.Path
		}
		if len(ref.Key) <= 128 {
			field = ref.Key
		}
	}
	prefix := ""
	if candidate {
		prefix = "candidate_"
	}
	return []slog.Attr{slog.String(prefix+"mount", mount), slog.String(prefix+"logical_path", path), slog.String(prefix+"field", field)}
}
