// Package tokenregistry holds private_key_jwt access tokens only in process memory.
package tokenregistry

import (
	"context"
	"errors"
	"sync"
	"time"
)

var (
	ErrUnavailable = errors.New("memory token is unavailable")
	ErrExpired     = errors.New("memory token is expired")
)

type Owner struct {
	Workspace     string
	ProviderID    string
	Provider      string
	CredentialKey string
}

type Value struct {
	Token     string
	ExpiresAt time.Time
}

type Refresh func(context.Context) (Value, error)

type key struct {
	Owner
	Reference string
}

type binding struct {
	profileID   string
	fingerprint string
	refresh     Refresh
	value       Value
	refreshing  bool
	wait        chan struct{}
}

type Registry struct {
	mu       sync.Mutex
	bindings map[key]*binding
	now      func() time.Time
	waiting  func()
}

func New() *Registry {
	return &Registry{bindings: make(map[key]*binding), now: time.Now}
}

func (r *Registry) Register(owner Owner, profileID, fingerprint, reference string, refresh Refresh) error {
	if r == nil || owner.Workspace == "" || owner.ProviderID == "" || owner.Provider == "" || owner.CredentialKey == "" || profileID == "" || fingerprint == "" || reference == "" || refresh == nil {
		return errors.New("incomplete memory token binding")
	}
	k := key{Owner: owner, Reference: reference}
	r.mu.Lock()
	defer r.mu.Unlock()
	if current := r.bindings[k]; current != nil {
		if current.profileID != profileID {
			return errors.New("memory token binding conflict")
		}
		if current.fingerprint != fingerprint {
			closeWaitLocked(current)
			delete(r.bindings, k)
			r.bindings[k] = &binding{profileID: profileID, fingerprint: fingerprint, refresh: refresh, wait: make(chan struct{})}
			return nil
		}
		current.refresh = refresh
		return nil
	}
	r.bindings[k] = &binding{profileID: profileID, fingerprint: fingerprint, refresh: refresh, wait: make(chan struct{})}
	return nil
}

func (r *Registry) Unregister(owner Owner, reference string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	k := key{Owner: owner, Reference: reference}
	if current := r.bindings[k]; current != nil {
		closeWaitLocked(current)
		delete(r.bindings, k)
	}
	r.mu.Unlock()
}

func closeWaitLocked(current *binding) {
	if current == nil || current.wait == nil {
		return
	}
	close(current.wait)
	current.wait = nil
}

// ProfileID returns the profile identity for an owner/reference binding.
// It is diagnostic metadata only; an empty result means no active binding.
func (r *Registry) ProfileID(owner Owner, reference string) string {
	if r == nil {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if current := r.bindings[key{Owner: owner, Reference: reference}]; current != nil {
		return current.profileID
	}
	return ""
}

func (r *Registry) SetForProfile(workspace, profileID, fingerprint, reference, token string, expiresAt time.Time) {
	if r == nil || token == "" || expiresAt.IsZero() || fingerprint == "" {
		return
	}
	r.mu.Lock()
	for k, current := range r.bindings {
		if k.Workspace == workspace && current.profileID == profileID && current.fingerprint == fingerprint && k.Reference == reference {
			current.value = Value{Token: token, ExpiresAt: expiresAt}
		}
	}
	r.mu.Unlock()
}

func (r *Registry) Lookup(ctx context.Context, owner Owner, reference string) (Value, bool, error) {
	return r.lookup(ctx, owner, reference, nil)
}

// LookupObserved reports the token state observed under the existing lookup lock.
// On refresh failure this is the last state observed before refresh/wait, not
// an additional lookup or a claim about the state after a concurrent mutation.
func (r *Registry) LookupObserved(ctx context.Context, owner Owner, reference string) (Value, bool, string, error) {
	observed := "not_observed"
	value, matched, err := r.lookup(ctx, owner, reference, &observed)
	return value, matched, observed, err
}

func (r *Registry) lookup(ctx context.Context, owner Owner, reference string, observed *string) (Value, bool, error) {
	if r == nil {
		return Value{}, false, nil
	}
	k := key{Owner: owner, Reference: reference}
	for {
		r.mu.Lock()
		current := r.bindings[k]
		if current == nil {
			r.mu.Unlock()
			return Value{}, false, nil
		}
		now := r.now()
		if observed != nil {
			*observed = "missing"
			if current.value.Token != "" {
				*observed = "expired"
				if current.value.ExpiresAt.After(now) {
					*observed = "valid"
				}
			}
		}
		if current.value.Token != "" && current.value.ExpiresAt.After(now) {
			value := current.value
			r.mu.Unlock()
			return value, true, nil
		}
		if current.refreshing {
			wait := current.wait
			waiting := r.waiting
			r.mu.Unlock()
			if waiting != nil {
				waiting()
			}
			if wait == nil {
				continue
			}
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return Value{}, true, ctx.Err()
			}
		}
		current.refreshing = true
		wait := current.wait
		refresh := current.refresh
		binding := current
		r.mu.Unlock()

		value, err := refresh(ctx)
		r.mu.Lock()
		current = r.bindings[k]
		if current != binding {
			closeWaitLocked(binding)
			r.mu.Unlock()
			return Value{}, true, ErrUnavailable
		}
		current.refreshing = false
		if err == nil && value.Token != "" && value.ExpiresAt.After(r.now()) {
			current.value = value
		} else if err == nil {
			err = ErrExpired
		}
		if current.wait == wait {
			closeWaitLocked(current)
		}
		if current.wait == nil {
			current.wait = make(chan struct{})
		}
		r.mu.Unlock()
		if err != nil {
			return Value{}, true, err
		}
		return value, true, nil
	}
}

func (r *Registry) Clear() {
	if r == nil {
		return
	}
	r.mu.Lock()
	for _, current := range r.bindings {
		current.value = Value{}
	}
	r.mu.Unlock()
}

// SetNowForTest overrides time for deterministic expiry tests.
func (r *Registry) SetNowForTest(now func() time.Time) {
	r.mu.Lock()
	r.now = now
	r.mu.Unlock()
}

// SetWaitingForTest is invoked after a Lookup has observed an in-flight refresh
// and released the registry mutex, before it blocks on that generation's wait channel.
func (r *Registry) SetWaitingForTest(waiting func()) {
	r.mu.Lock()
	r.waiting = waiting
	r.mu.Unlock()
}
