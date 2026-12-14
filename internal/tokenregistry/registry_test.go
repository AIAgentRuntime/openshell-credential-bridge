package tokenregistry

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestUnregisterDoesNotAcceptInFlightRefresh(t *testing.T) {
	registry := New()
	owner := Owner{Workspace: "team-a", ProviderID: "provider-id", Provider: "provider", CredentialKey: "ACCESS_TOKEN"}
	started := make(chan struct{})
	release := make(chan struct{})
	if err := registry.Register(owner, "profile-a", "fp-a", "hcv:secret/data/tokens/a#access_token", func(context.Context) (Value, error) {
		close(started)
		<-release
		return Value{Token: "stale-token", ExpiresAt: time.Now().Add(time.Hour)}, nil
	}); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, matched, err := registry.Lookup(context.Background(), owner, "hcv:secret/data/tokens/a#access_token")
		if !matched {
			result <- errors.New("lookup lost binding during refresh")
			return
		}
		result <- err
	}()
	<-started
	registry.Unregister(owner, "hcv:secret/data/tokens/a#access_token")
	close(release)
	if err := <-result; !errors.Is(err, ErrUnavailable) {
		t.Fatalf("in-flight refresh error = %v, want unavailable", err)
	}
	if _, matched, err := registry.Lookup(context.Background(), owner, "hcv:secret/data/tokens/a#access_token"); matched || err != nil {
		t.Fatalf("unregistered binding lookup = matched %v, err %v", matched, err)
	}
}

func TestLookupRequiresExactOwnerAndReference(t *testing.T) {
	registry := New()
	owner := Owner{Workspace: "team-a", ProviderID: "provider-id", Provider: "provider", CredentialKey: "ACCESS_TOKEN"}
	refreshes := 0
	if err := registry.Register(owner, "profile-a", "fp-a", "hcv:secret/data/tokens/a#access_token", func(context.Context) (Value, error) {
		refreshes++
		return Value{Token: "token", ExpiresAt: time.Now().Add(time.Minute)}, nil
	}); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		owner Owner
		ref   string
	}{
		{name: "workspace", owner: Owner{Workspace: "team-b", ProviderID: owner.ProviderID, Provider: owner.Provider, CredentialKey: owner.CredentialKey}, ref: "hcv:secret/data/tokens/a#access_token"},
		{name: "provider-id", owner: Owner{Workspace: owner.Workspace, ProviderID: "other-id", Provider: owner.Provider, CredentialKey: owner.CredentialKey}, ref: "hcv:secret/data/tokens/a#access_token"},
		{name: "provider", owner: Owner{Workspace: owner.Workspace, ProviderID: owner.ProviderID, Provider: "other-provider", CredentialKey: owner.CredentialKey}, ref: "hcv:secret/data/tokens/a#access_token"},
		{name: "credential-key", owner: Owner{Workspace: owner.Workspace, ProviderID: owner.ProviderID, Provider: owner.Provider, CredentialKey: "OTHER_TOKEN"}, ref: "hcv:secret/data/tokens/a#access_token"},
		{name: "reference", owner: owner, ref: "hcv:secret/data/tokens/other#access_token"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			value, matched, err := registry.Lookup(context.Background(), tc.owner, tc.ref)
			if err != nil || matched || value.Token != "" {
				t.Fatalf("lookup = %#v, matched=%v, err=%v", value, matched, err)
			}
		})
	}
	if refreshes != 0 {
		t.Fatalf("mismatched lookups triggered %d refreshes", refreshes)
	}
}

func TestRegisterRejectsProfileConflict(t *testing.T) {
	registry := New()
	owner := Owner{Workspace: "team-a", ProviderID: "provider-id", Provider: "provider", CredentialKey: "ACCESS_TOKEN"}
	refresh := func(context.Context) (Value, error) {
		return Value{Token: "token", ExpiresAt: time.Now().Add(time.Minute)}, nil
	}
	if err := registry.Register(owner, "profile-a", "fp-a", "hcv:secret/data/tokens/a#access_token", refresh); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(owner, "profile-b", "fp-b", "hcv:secret/data/tokens/a#access_token", refresh); err == nil {
		t.Fatal("conflicting registration was accepted")
	}
}

func TestRegisterFingerprintChangeRejectsInFlightRefresh(t *testing.T) {
	registry := New()
	owner := Owner{Workspace: "team-a", ProviderID: "provider-id", Provider: "provider", CredentialKey: "ACCESS_TOKEN"}
	started := make(chan struct{})
	release := make(chan struct{})
	if err := registry.Register(owner, "profile-a", "fp-old", "hcv:secret/data/tokens/a#access_token", func(context.Context) (Value, error) {
		close(started)
		<-release
		return Value{Token: "old-token", ExpiresAt: time.Now().Add(time.Hour)}, nil
	}); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, _, err := registry.Lookup(context.Background(), owner, "hcv:secret/data/tokens/a#access_token")
		result <- err
	}()
	<-started
	if err := registry.Register(owner, "profile-a", "fp-new", "hcv:secret/data/tokens/a#access_token", func(context.Context) (Value, error) {
		return Value{Token: "new-token", ExpiresAt: time.Now().Add(time.Hour)}, nil
	}); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-result; !errors.Is(err, ErrUnavailable) {
		t.Fatalf("stale refresh error = %v, want unavailable", err)
	}
	value, matched, err := registry.Lookup(context.Background(), owner, "hcv:secret/data/tokens/a#access_token")
	if err != nil || !matched || value.Token != "new-token" {
		t.Fatalf("new contract lookup = %#v matched=%v err=%v", value, matched, err)
	}
}

func waitForLookupWaiting(t *testing.T, registry *Registry) <-chan struct{} {
	t.Helper()
	waiting := make(chan struct{})
	registry.SetWaitingForTest(syncOnce(waiting))
	return waiting
}

func syncOnce(ch chan struct{}) func() {
	var once sync.Once
	return func() { once.Do(func() { close(ch) }) }
}

func TestUnregisterWakesWaitingLookup(t *testing.T) {
	registry := New()
	owner := Owner{Workspace: "team-a", ProviderID: "provider-id", Provider: "provider", CredentialKey: "ACCESS_TOKEN"}
	started := make(chan struct{})
	release := make(chan struct{})
	if err := registry.Register(owner, "profile-a", "fp-a", "hcv:secret/data/tokens/a#access_token", func(context.Context) (Value, error) {
		close(started)
		<-release
		return Value{Token: "old-token", ExpiresAt: time.Now().Add(time.Hour)}, nil
	}); err != nil {
		t.Fatal(err)
	}
	first := make(chan error, 1)
	go func() {
		_, _, err := registry.Lookup(context.Background(), owner, "hcv:secret/data/tokens/a#access_token")
		first <- err
	}()
	<-started
	waiting := waitForLookupWaiting(t, registry)
	second := make(chan struct {
		matched bool
		err     error
	}, 1)
	go func() {
		_, matched, err := registry.Lookup(context.Background(), owner, "hcv:secret/data/tokens/a#access_token")
		second <- struct {
			matched bool
			err     error
		}{matched, err}
	}()
	<-waiting
	select {
	case got := <-second:
		t.Fatalf("waiting lookup returned before unregister: %+v", got)
	default:
	}
	registry.Unregister(owner, "hcv:secret/data/tokens/a#access_token")
	got := <-second
	if got.matched || got.err != nil {
		t.Fatalf("woken lookup = matched %v err %v, want unmatched", got.matched, got.err)
	}
	close(release)
	if err := <-first; !errors.Is(err, ErrUnavailable) {
		t.Fatalf("in-flight refresh error = %v, want unavailable", err)
	}
	value, matched, err := registry.Lookup(context.Background(), owner, "hcv:secret/data/tokens/a#access_token")
	if matched || err != nil || value.Token != "" {
		t.Fatalf("revoked handle lookup = %#v matched=%v err=%v", value, matched, err)
	}
}

func TestFingerprintReplaceWakesWaitingLookup(t *testing.T) {
	registry := New()
	owner := Owner{Workspace: "team-a", ProviderID: "provider-id", Provider: "provider", CredentialKey: "ACCESS_TOKEN"}
	started := make(chan struct{})
	release := make(chan struct{})
	if err := registry.Register(owner, "profile-a", "fp-old", "hcv:secret/data/tokens/a#access_token", func(context.Context) (Value, error) {
		close(started)
		<-release
		return Value{Token: "old-token", ExpiresAt: time.Now().Add(time.Hour)}, nil
	}); err != nil {
		t.Fatal(err)
	}
	first := make(chan error, 1)
	go func() {
		_, _, err := registry.Lookup(context.Background(), owner, "hcv:secret/data/tokens/a#access_token")
		first <- err
	}()
	<-started
	waiting := waitForLookupWaiting(t, registry)
	second := make(chan struct {
		value   Value
		matched bool
		err     error
	}, 1)
	go func() {
		value, matched, err := registry.Lookup(context.Background(), owner, "hcv:secret/data/tokens/a#access_token")
		second <- struct {
			value   Value
			matched bool
			err     error
		}{value, matched, err}
	}()
	<-waiting
	if err := registry.Register(owner, "profile-a", "fp-new", "hcv:secret/data/tokens/a#access_token", func(context.Context) (Value, error) {
		return Value{Token: "new-token", ExpiresAt: time.Now().Add(time.Hour)}, nil
	}); err != nil {
		t.Fatal(err)
	}
	got := <-second
	if got.err != nil || !got.matched || got.value.Token != "new-token" {
		t.Fatalf("woken lookup = %#v matched=%v err=%v", got.value, got.matched, got.err)
	}
	close(release)
	if err := <-first; !errors.Is(err, ErrUnavailable) {
		t.Fatalf("stale refresh error = %v, want unavailable", err)
	}
	value, matched, err := registry.Lookup(context.Background(), owner, "hcv:secret/data/tokens/a#access_token")
	if err != nil || !matched || value.Token != "new-token" {
		t.Fatalf("new binding lookup = %#v matched=%v err=%v", value, matched, err)
	}
}

func TestWaitingLookupCancelDoesNotWakeOthersOrCloseNewWait(t *testing.T) {
	registry := New()
	owner := Owner{Workspace: "team-a", ProviderID: "provider-id", Provider: "provider", CredentialKey: "ACCESS_TOKEN"}
	started := make(chan struct{})
	release := make(chan struct{})
	if err := registry.Register(owner, "profile-a", "fp-a", "hcv:secret/data/tokens/a#access_token", func(context.Context) (Value, error) {
		close(started)
		<-release
		return Value{Token: "live-token", ExpiresAt: time.Now().Add(time.Hour)}, nil
	}); err != nil {
		t.Fatal(err)
	}
	first := make(chan error, 1)
	go func() {
		_, _, err := registry.Lookup(context.Background(), owner, "hcv:secret/data/tokens/a#access_token")
		first <- err
	}()
	<-started
	waiting := waitForLookupWaiting(t, registry)
	ctx, cancel := context.WithCancel(context.Background())
	canceled := make(chan error, 1)
	go func() {
		_, _, err := registry.Lookup(ctx, owner, "hcv:secret/data/tokens/a#access_token")
		canceled <- err
	}()
	<-waiting
	cancel()
	if err := <-canceled; !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled lookup err = %v", err)
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatalf("singleflight refresh err = %v", err)
	}
	value, matched, err := registry.Lookup(context.Background(), owner, "hcv:secret/data/tokens/a#access_token")
	if err != nil || !matched || value.Token != "live-token" {
		t.Fatalf("post-cancel lookup = %#v matched=%v err=%v", value, matched, err)
	}
}
