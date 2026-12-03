package storage

import (
	"context"
	"errors"
)

const (
	TypeManaged   = "bridge.credential.gateway-encrypted"
	TypeReference = "bridge.credential.hcv-reference"
)

var (
	ErrNotFound      = errors.New("credential object not found")
	ErrAlreadyExists = errors.New("credential object already exists")
	ErrConflict      = errors.New("credential object write conflict")
	ErrUnavailable   = errors.New("credential storage unavailable")
)

type Owner struct {
	Workspace     string
	ProviderID    string
	Provider      string
	CredentialKey string
	ObjectID      string
}

type Key struct {
	ObjectType string
	ID         string
}

type Object struct {
	Key
	Owner           Owner
	Payload         []byte
	ResourceVersion uint64
}

// Condition selects exactly one of create-only or replace at the given version.
type Condition struct {
	MustCreate              bool
	ExpectedResourceVersion *uint64
}

type Write struct {
	Object
	Condition Condition
}

// ObjectStore persists opaque payloads. A newly created object starts at version 1.
// A matched replacement increments the version without altering the owner.
// A replacement of a missing object conflicts; deletion of a missing object succeeds.
type ObjectStore interface {
	Get(ctx context.Context, key Key) (Object, error)
	Put(ctx context.Context, write Write) error
	Delete(ctx context.Context, key Key, expected uint64) error
}
