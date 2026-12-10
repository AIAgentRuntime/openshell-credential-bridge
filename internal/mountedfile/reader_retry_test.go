package mountedfile

import (
	"errors"
	"testing"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
)

func TestReadWithNotFoundRetryHandlesRotationWindow(t *testing.T) {
	attempts := 0
	value, err := readWithNotFoundRetry(t.Context(), func() (string, error) {
		attempts++
		if attempts == 1 {
			return "", backend.ErrNotFound
		}
		return "rotated", nil
	})
	if err != nil || value != "rotated" || attempts != 2 {
		t.Fatalf("retry result = %q, %v, attempts=%d", value, err, attempts)
	}
}

func TestReadWithNotFoundRetryPreservesFinalError(t *testing.T) {
	attempts := 0
	value, err := readWithNotFoundRetry(t.Context(), func() (string, error) {
		attempts++
		return "", backend.ErrNotFound
	})
	if !errors.Is(err, backend.ErrNotFound) || value != "" || attempts != 2 {
		t.Fatalf("final result = %q, %v, attempts=%d", value, err, attempts)
	}
}
