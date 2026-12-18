package driver

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"unicode"

	model "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func rpcOwner(workspace, id, provider, key string) storage.Owner {
	return storage.Owner{Workspace: workspace, ProviderID: id, Provider: provider, CredentialKey: key}
}

func validIdentity(s string) bool {
	return len(s) <= 512 && strings.TrimSpace(s) != "" && strings.IndexFunc(s, unicode.IsControl) < 0
}

func validateOwner(o storage.Owner) error {
	for _, field := range [...]string{o.Workspace, o.ProviderID, o.Provider, o.CredentialKey} {
		if !validIdentity(field) {
			return status.Error(codes.InvalidArgument, "workspace, provider_id, provider and credential_key are required")
		}
	}
	return nil
}

const idBytes = 16

func newID() string {
	var id [idBytes]byte
	rand.Read(id[:]) // Since Go 1.24, rand.Read always fills its buffer or terminates.
	return hex.EncodeToString(id[:])
}

const (
	referencePrefix = "hcv:v1:"
	managedPrefix   = "db:v1:"
)

// Authenticate owner even after the record is gone, so idempotent deletion
// needs no tombstone and does not grant success to a different owner.
func (d *Driver) handleTag(key storage.Key, o storage.Owner) []byte {
	return d.codec.Tag("handle", Name, key.ObjectType, key.ID, o.Workspace, o.ProviderID, o.Provider, o.CredentialKey)
}

func (d *Driver) makeHandle(key storage.Key, o storage.Owner) *model.CredentialHandle {
	prefix := managedPrefix
	if key.ObjectType == storage.TypeReference {
		prefix = referencePrefix
	}
	return &model.CredentialHandle{Driver: Name, Handle: prefix + key.ID + "." + base64.RawURLEncoding.EncodeToString(d.handleTag(key, o))}
}

func (d *Driver) parseHandle(h *model.CredentialHandle, o storage.Owner) (storage.Key, error) {
	if err := validateOwner(o); err != nil {
		return storage.Key{}, err
	}
	invalid := status.Error(codes.InvalidArgument, "invalid credential handle")
	if h == nil || h.Driver != Name {
		return storage.Key{}, invalid
	}
	var key storage.Key
	var rest string
	switch {
	case strings.HasPrefix(h.Handle, referencePrefix):
		key.ObjectType, rest = storage.TypeReference, h.Handle[len(referencePrefix):]
	case strings.HasPrefix(h.Handle, managedPrefix):
		key.ObjectType, rest = storage.TypeManaged, h.Handle[len(managedPrefix):]
	default:
		return storage.Key{}, invalid
	}
	id, encodedTag, ok := strings.Cut(rest, ".")
	if !ok || len(id) != 2*idBytes || len(encodedTag) != base64.RawURLEncoding.EncodedLen(32) {
		return storage.Key{}, invalid
	}
	for i := range len(id) {
		c := id[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return storage.Key{}, invalid
		}
	}
	tag, err := base64.RawURLEncoding.Strict().DecodeString(encodedTag)
	if err != nil || len(tag) != 32 {
		return storage.Key{}, invalid
	}
	key.ID = id
	if !hmac.Equal(tag, d.handleTag(key, o)) {
		return storage.Key{}, status.Error(codes.PermissionDenied, "credential handle owner mismatch")
	}
	return key, nil
}

func (d *Driver) get(ctx context.Context, key storage.Key, o storage.Owner) (storage.Object, error) {
	obj, err := d.store.Get(ctx, key)
	if err != nil {
		return storage.Object{}, rpcError(err)
	}
	o.ObjectID = obj.Owner.ObjectID // The protocol does not repeat object_id on read or delete.
	if obj.Owner != o {
		return storage.Object{}, status.Error(codes.PermissionDenied, "credential record owner mismatch")
	}
	return obj, nil
}

type referencePayload struct {
	Version int    `json:"version"`
	ID      string `json:"id"`
	Mount   string `json:"mount"`
	Path    string `json:"logical_path"`
	Key     string `json:"key"`
	Tag     []byte `json:"tag"`
}

func (d *Driver) referenceTag(key storage.Key, o storage.Owner, ref referencePayload) []byte {
	return d.codec.Tag("reference-v1", key.ObjectType, key.ID, o.Workspace, o.ProviderID, o.Provider,
		o.CredentialKey, o.ObjectID, ref.Mount, ref.Path, ref.Key)
}

func (d *Driver) put(ctx context.Context, key storage.Key, o storage.Owner, ref backend.Reference, value string, condition storage.Condition) error {
	var payload []byte
	var err error
	if key.ObjectType == storage.TypeReference {
		// Authenticate the full selector so the transform survives a reload.
		_, selector, _ := strings.Cut(value, "#")
		p := referencePayload{Version: 1, ID: key.ID, Mount: ref.Mount, Path: ref.Path, Key: selector}
		p.Tag = d.referenceTag(key, o, p)
		payload, err = json.Marshal(p)
	} else {
		payload, err = d.codec.Seal(key, o, value)
	}
	if err != nil {
		return err
	}
	return d.store.Put(ctx, storage.Write{Object: storage.Object{Key: key, Owner: o, Payload: payload}, Condition: condition})
}

func (d *Driver) decode(obj storage.Object) (string, error) {
	if obj.ObjectType == storage.TypeReference {
		var ref referencePayload
		if err := json.Unmarshal(obj.Payload, &ref); err != nil || ref.Version != 1 || ref.ID != obj.ID ||
			!hmac.Equal(ref.Tag, d.referenceTag(obj.Key, obj.Owner, ref)) {
			return "", status.Error(codes.DataLoss, "invalid stored Vault reference")
		}
		return "hcv:" + ref.Mount + "/" + kvDataRoute + ref.Path + "#" + ref.Key, nil
	}
	value, err := d.codec.Open(obj.Key, obj.Owner, obj.Payload)
	if err != nil {
		return "", status.Error(codes.DataLoss, "credential envelope authentication failed")
	}
	return value, nil
}
