package vault

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/hashicorp/vault/api"
)

type operationKey struct{}

type operationInfo struct {
	name   string
	status atomic.Int64
}

func operationContext(ctx context.Context, operation string) context.Context {
	return context.WithValue(ctx, operationKey{}, &operationInfo{name: operation})
}

// diagnosticError retains only safe metadata alongside the public error
// category. The original HTTP error and response body are deliberately dropped.
type diagnosticError struct {
	cause     error
	operation string
	reason    string
	status    int
}

func (e *diagnosticError) Error() string { return e.cause.Error() }
func (e *diagnosticError) Unwrap() error { return e.cause }

func diagnosticFailure(ctx context.Context, err error, operation string, auth bool) error {
	var existing *diagnosticError
	if errors.As(err, &existing) {
		return err
	}
	detail := &diagnosticError{cause: classify(err, auth), operation: operation, reason: diagnosticReason(err)}
	if info, _ := ctx.Value(operationKey{}).(*operationInfo); info != nil {
		detail.status = int(info.status.Load())
	}
	var response *api.ResponseError
	if errors.As(err, &response) {
		detail.status = response.StatusCode
	}
	return backend.WithReadStatus(detail, detail.status)
}

func diagnosticCause(err, cause error) error {
	var detail *diagnosticError
	if errors.As(err, &detail) {
		copy := *detail
		copy.cause = cause
		return &copy
	}
	return cause
}

func diagnosticAttrs(err error) []slog.Attr {
	var detail *diagnosticError
	if !errors.As(err, &detail) {
		attrs := []slog.Attr{slog.String("reason", diagnosticReason(err))}
		var response *api.ResponseError
		if errors.As(err, &response) {
			attrs = append(attrs, slog.Int("status", response.StatusCode))
		}
		return attrs
	}
	attrs := []slog.Attr{
		slog.String("failed_operation", detail.operation),
		slog.String("reason", detail.reason),
	}
	if detail.status != 0 {
		attrs = append(attrs, slog.Int("status", detail.status))
	}
	return attrs
}

// diagnosticReason returns only fixed labels. Never format SDK errors: they can
// contain request URLs, tokens, secret paths or arbitrary response bodies.
func diagnosticReason(err error) string {
	if err == nil {
		return "ok"
	}
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var verification *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	var dns *net.DNSError
	var response *api.ResponseError
	var syntax *json.SyntaxError
	var value *json.UnmarshalTypeError
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.As(err, &unknown):
		return "tls_unknown_authority"
	case errors.As(err, &hostname):
		return "tls_hostname_mismatch"
	case errors.As(err, &invalid):
		return "tls_certificate_invalid"
	case errors.As(err, &verification):
		return "tls_verification_failed"
	case errors.As(err, &record):
		return "tls_protocol_error"
	case errors.As(err, &dns):
		return "dns_error"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection_refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "connection_reset"
	case errors.Is(err, os.ErrNotExist):
		return "file_not_found"
	case errors.Is(err, os.ErrPermission):
		return "file_permission_denied"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "unexpected_eof"
	case errors.As(err, &syntax), errors.As(err, &value):
		return "invalid_json"
	case errors.As(err, &response):
		return "http_status"
	case errors.Is(err, api.ErrSecretNotFound):
		return "not_found"
	}
	var network net.Error
	if errors.As(err, &network) {
		if network.Timeout() {
			return "timeout"
		}
		return "network_error"
	}
	switch {
	case errors.Is(err, backend.ErrUnauthenticated):
		return "unauthenticated"
	case errors.Is(err, backend.ErrForbidden):
		return "forbidden"
	case errors.Is(err, backend.ErrNotFound):
		return "not_found"
	case errors.Is(err, backend.ErrInvalidData):
		return "invalid_data"
	case errors.Is(err, backend.ErrTLS):
		return "tls_error"
	default:
		return "unavailable"
	}
}

func (c *Client) logOperation(ctx context.Context, operation string, start time.Time, err error) {
	level := slog.LevelDebug
	// Maintenance failures are logged once by failureLocked with retry details.
	if operation == "read" && err != nil && !errors.Is(err, context.Canceled) {
		level = slog.LevelWarn
	}
	logger := c.observer.Log()
	if !logger.Enabled(ctx, level) {
		return
	}
	attrs := []slog.Attr{
		slog.String("operation", operation),
		slog.String("result", operationResult(err)),
		slog.Duration("duration", time.Since(start)),
	}
	if err != nil {
		category := failureCategory(err)
		if category == "unavailable" && !errors.Is(err, backend.ErrUnavailable) {
			category = failureCategory(classify(err, operation == "auth" || operation == "renew"))
		}
		attrs = append(attrs, slog.String("category", category))
		attrs = append(attrs, diagnosticAttrs(err)...)
	}
	logger.LogAttrs(ctx, level, "vault operation", attrs...)
}
