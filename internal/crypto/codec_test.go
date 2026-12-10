package crypto_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/crypto"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
)

func TestLoadRequiresExactly32RawBytes(t *testing.T) {
	t.Parallel()
	key := append(bytes.Repeat([]byte{0xff}, 31), '\n')
	path := filepath.Join(t.TempDir(), "kek")
	if _, err := crypto.Load(path, "test"); err == nil {
		t.Fatal("loaded a missing key")
	}
	for _, tc := range []struct {
		name string
		data []byte
		ok   bool
	}{
		{name: "short", data: key[:31]},
		{name: "trailing byte", data: append(bytes.Clone(key), '\n')},
		{name: "exact binary", data: key, ok: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := crypto.Load(path, "test")
			if (err == nil) != tc.ok {
				t.Fatalf("load key (%s) = %v", tc.name, err)
			}
			if tc.ok {
				direct, err := crypto.New(key, "test")
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(loaded.Tag("test"), direct.Tag("test")) {
					t.Fatal("loading a key altered the raw bytes")
				}
			}
		})
	}
}

func TestCodecAuthenticatesEnvelopeAndOwner(t *testing.T) {
	t.Parallel()
	const plaintext = "credential-plaintext-never-in-envelope\nwith literal bytes ✓"
	codec := newCodec(t, 0x3c, "test-v1")
	key := storage.Key{ObjectType: storage.TypeManaged, ID: "opaque-id"}
	owner := storage.Owner{Workspace: "tenant", ProviderID: "provider-id", Provider: "provider", CredentialKey: "key", ObjectID: "stage"}
	seal := func() []byte {
		t.Helper()
		payload, err := codec.Seal(key, owner, plaintext)
		if err != nil {
			t.Fatal(err)
		}
		return payload
	}
	payload := seal()
	if bytes.Contains(payload, []byte("credential-plaintext-never-in-envelope")) {
		t.Fatal("envelope contains plaintext")
	}
	if value, err := codec.Open(key, owner, payload); err != nil || value != plaintext {
		t.Fatalf("could not round-trip credential: %v", err)
	}
	reference := key
	reference.ObjectType = storage.TypeReference
	mustReject(t, codec, reference, owner, payload)
	mustReject(t, newCodec(t, 0x1f, "test-v1"), key, owner, payload)
	mustReject(t, newCodec(t, 0x3c, "different-key-id"), key, owner, payload)

	for _, tc := range []struct {
		field  string
		change func(*storage.Key, *storage.Owner)
	}{
		{field: "id", change: func(k *storage.Key, _ *storage.Owner) { k.ID = "altered" }},
		{field: "workspace", change: func(_ *storage.Key, o *storage.Owner) { o.Workspace = "altered" }},
		{field: "provider_id", change: func(_ *storage.Key, o *storage.Owner) { o.ProviderID = "altered" }},
		{field: "provider_name", change: func(_ *storage.Key, o *storage.Owner) { o.Provider = "altered" }},
		{field: "credential_key", change: func(_ *storage.Key, o *storage.Owner) { o.CredentialKey = "altered" }},
		{field: "object_id", change: func(_ *storage.Key, o *storage.Owner) { o.ObjectID = "altered" }},
	} {
		t.Run(tc.field, func(t *testing.T) {
			key, owner := key, owner
			tc.change(&key, &owner)
			// Change both the caller's context and the clear metadata. Only the
			// authenticated binding can catch this attempted transplant.
			altered := replaceField(t, payload, tc.field, json.RawMessage(`"altered"`))
			mustReject(t, codec, key, owner, altered)
		})
	}

	t.Run("different writes do not share DEKs", func(t *testing.T) {
		second := objectFields(t, seal())
		mustReject(t, codec, key, owner, replaceField(t, payload, "value", second["value"]))
	})
	t.Run("invalid nonce is rejected", func(t *testing.T) {
		value := objectFields(t, objectFields(t, payload)["value"])
		value["nonce"] = json.RawMessage(`"AA=="`)
		bad, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		mustReject(t, codec, key, owner, replaceField(t, payload, "value", bad))
	})
}

func TestTagSeparatesFieldsAndDomains(t *testing.T) {
	t.Parallel()
	codec := newCodec(t, 0x3c, "test")
	tag := codec.Tag("owner", "ab", "c")
	for _, tc := range []struct {
		name string
		tag  []byte
	}{
		{name: "field boundary", tag: codec.Tag("owner", "a", "bc")},
		{name: "missing versus empty", tag: codec.Tag("owner", "ab", "c", "")},
		{name: "domain", tag: codec.Tag("reference", "ab", "c")},
		{name: "key", tag: newCodec(t, 0xaf, "test").Tag("owner", "ab", "c")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if bytes.Equal(tag, tc.tag) {
				t.Fatal("distinct tag inputs produced the same tag")
			}
		})
	}
}

func newCodec(t *testing.T, b byte, keyID string) *crypto.Codec {
	t.Helper()
	codec, err := crypto.New(bytes.Repeat([]byte{b}, 32), keyID)
	if err != nil {
		t.Fatal(err)
	}
	return codec
}

func mustReject(t *testing.T, codec *crypto.Codec, key storage.Key, owner storage.Owner, payload []byte) {
	t.Helper()
	if plaintext, err := codec.Open(key, owner, payload); err == nil || plaintext != "" {
		t.Fatal("invalid envelope returned a credential")
	}
}

func objectFields(t *testing.T, payload []byte) map[string]json.RawMessage {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		t.Fatal(err)
	}
	return fields
}

func replaceField(t *testing.T, payload []byte, name string, value json.RawMessage) []byte {
	t.Helper()
	fields := objectFields(t, payload)
	fields[name] = value
	updated, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return updated
}
