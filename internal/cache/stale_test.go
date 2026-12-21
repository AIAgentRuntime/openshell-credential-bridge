package cache

import (
	"context"
	"errors"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"testing"
	"time"
)

func TestStaleIfErrorBoundedStrictAndNoTimestampAdvance(t *testing.T) {
	now := time.Unix(100, 0)
	var failure error
	r, err := New(readFunc(func(context.Context, string, string) (map[string]any, error) {
		if failure != nil {
			return nil, failure
		}
		return map[string]any{"key": "A"}, nil
	}), "ws", Options{TTL: time.Second, StaleIfError: 2 * time.Second, MaxEntries: 4})
	if err != nil {
		t.Fatal(err)
	}
	r.now = func() time.Time { return now }
	refs := []backend.Reference{{Mount: "secret", Path: "team/a", Key: "key"}}
	if _, err = r.Resolve(t.Context(), refs); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	failure = backend.ErrTransient
	if v, err := r.Resolve(t.Context(), refs); err != nil || v[0] != "A" {
		t.Fatal("bounded transient fallback failed", err)
	}
	if _, err = r.Resolve(FreshContext(t.Context()), refs); !errors.Is(err, backend.ErrTransient) {
		t.Fatal("fresh read fell back")
	}
	now = now.Add(time.Second)
	if _, err = r.Resolve(t.Context(), refs); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	if _, err = r.Resolve(t.Context(), refs); !errors.Is(err, backend.ErrTransient) {
		t.Fatal("fallback extended original deadline")
	}
}
func TestStaleIfErrorNeverSurvivesHardFailure(t *testing.T) {
	for _, hard := range []error{backend.ErrForbidden, backend.ErrNotFound, backend.ErrUnauthenticated, backend.ErrInvalidData, backend.ErrUnavailable} {
		t.Run(hard.Error(), func(t *testing.T) {
			now := time.Unix(100, 0)
			var failure error
			r, _ := New(readFunc(func(context.Context, string, string) (map[string]any, error) {
				if failure != nil {
					return nil, failure
				}
				return map[string]any{"key": "A"}, nil
			}), "ws", Options{TTL: time.Second, StaleIfError: time.Minute, MaxEntries: 4})
			r.now = func() time.Time { return now }
			refs := []backend.Reference{{Mount: "secret", Path: "team/a", Key: "key"}}
			_, _ = r.Resolve(t.Context(), refs)
			now = now.Add(time.Second)
			failure = hard
			if _, err := r.Resolve(t.Context(), refs); !errors.Is(err, hard) {
				t.Fatal("hard failure fell back")
			}
			failure = backend.ErrTransient
			if _, err := r.Resolve(t.Context(), refs); !errors.Is(err, backend.ErrTransient) {
				t.Fatal("hard-denied value resurrected")
			}
		})
	}
}
