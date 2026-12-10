package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
)

const (
	keySize      = 32
	version      = 1
	algorithm    = "AES-256-GCM"
	wrapPurpose  = "wrapped-dek"
	valuePurpose = "value"
)

var (
	errKey  = errors.New("invalid credential encryption key")
	errSeal = errors.New("could not encrypt credential")
	errOpen = errors.New("could not decrypt credential")
)

// Codec encrypts managed credentials and authenticates bridge metadata.
type Codec struct {
	kek    cipher.AEAD
	keyID  string
	tagKey []byte
}

type envelope struct {
	Version       int            `json:"version"`
	ID            string         `json:"id"`
	Provider      string         `json:"provider_name"`
	CredentialKey string         `json:"credential_key"`
	Workspace     string         `json:"workspace"`
	ProviderID    string         `json:"provider_id"`
	ObjectID      string         `json:"object_id"`
	Algorithm     string         `json:"algorithm"`
	KeyID         string         `json:"key_encryption_key_id"`
	WrappedDEK    encryptedBytes `json:"wrapped_dek"`
	Value         encryptedBytes `json:"value"`
}

type encryptedBytes struct {
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

// Load reads a raw 32-byte KEK without trimming or decoding it.
func Load(path, keyID string) (*Codec, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, errKey
	}
	defer file.Close()

	var key [keySize + 1]byte
	defer clear(key[:])
	n, err := io.ReadFull(file, key[:])
	if n != keySize || !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, errKey
	}
	return New(key[:keySize], keyID)
}

func New(key []byte, keyID string) (*Codec, error) {
	if len(key) != keySize || keyID == "" {
		return nil, errKey
	}
	kek, err := newGCM(key)
	if err != nil {
		return nil, errKey
	}
	tagKey, err := hkdf.Key(sha256.New, key, nil, "openshell-credential-bridge:metadata-key:v1", keySize)
	if err != nil {
		return nil, errKey
	}
	return &Codec{kek: kek, keyID: keyID, tagKey: tagKey}, nil
}

func (c *Codec) Seal(key storage.Key, owner storage.Owner, value string) ([]byte, error) {
	var dek [keySize]byte
	defer clear(dek[:])
	if _, err := rand.Read(dek[:]); err != nil {
		return nil, errSeal
	}
	gcm, err := newGCM(dek[:])
	if err != nil {
		return nil, errSeal
	}
	wrapped, err := sealBytes(c.kek, dek[:], c.aad(wrapPurpose, key, owner))
	if err != nil {
		return nil, errSeal
	}
	plain := []byte(value)
	defer clear(plain)
	sealed, err := sealBytes(gcm, plain, c.aad(valuePurpose, key, owner))
	if err != nil {
		return nil, errSeal
	}
	encoded, err := json.Marshal(envelope{
		Version: version, Algorithm: algorithm, KeyID: c.keyID,
		ID: key.ID, Workspace: owner.Workspace, ProviderID: owner.ProviderID,
		Provider: owner.Provider, CredentialKey: owner.CredentialKey, ObjectID: owner.ObjectID,
		WrappedDEK: wrapped, Value: sealed,
	})
	if err != nil {
		return nil, errSeal
	}
	return encoded, nil
}

func (c *Codec) Open(key storage.Key, owner storage.Owner, payload []byte) (string, error) {
	var encoded envelope
	if err := json.Unmarshal(payload, &encoded); err != nil {
		return "", errOpen
	}
	if encoded.Version != version || encoded.Algorithm != algorithm || encoded.KeyID != c.keyID ||
		encoded.ID != key.ID || encoded.Workspace != owner.Workspace || encoded.ProviderID != owner.ProviderID ||
		encoded.Provider != owner.Provider || encoded.CredentialKey != owner.CredentialKey || encoded.ObjectID != owner.ObjectID {
		return "", errOpen
	}
	dek, err := openBytes(c.kek, encoded.WrappedDEK, c.aad(wrapPurpose, key, owner))
	defer clear(dek)
	if err != nil || len(dek) != keySize {
		return "", errOpen
	}
	gcm, err := newGCM(dek)
	if err != nil {
		return "", errOpen
	}
	plaintext, err := openBytes(gcm, encoded.Value, c.aad(valuePurpose, key, owner))
	if err != nil {
		return "", errOpen
	}
	defer clear(plaintext)
	return string(plaintext), nil
}

// Tag returns an HMAC over an unambiguously framed domain and fields, using a
// key derived separately from the envelope wrapping key.
func (c *Codec) Tag(domain string, fields ...string) []byte {
	mac := hmac.New(sha256.New, c.tagKey)
	mac.Write(frame(domain, fields...))
	return mac.Sum(nil)
}

func (c *Codec) aad(purpose string, key storage.Key, owner storage.Owner) []byte {
	return frame("openshell-credential-bridge:envelope:v1", purpose, c.keyID, key.ObjectType, key.ID,
		owner.Workspace, owner.ProviderID, owner.Provider, owner.CredentialKey, owner.ObjectID)
}

func frame(domain string, fields ...string) []byte {
	n := 8 + len(domain)
	for _, field := range fields {
		n += 8 + len(field)
	}
	data := appendField(make([]byte, 0, n), domain)
	for _, field := range fields {
		data = appendField(data, field)
	}
	return data
}

func appendField(data []byte, field string) []byte {
	return append(binary.BigEndian.AppendUint64(data, uint64(len(field))), field...)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func sealBytes(gcm cipher.AEAD, plaintext, aad []byte) (encryptedBytes, error) {
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return encryptedBytes{}, err
	}
	return encryptedBytes{Nonce: nonce, Ciphertext: gcm.Seal(nil, nonce, plaintext, aad)}, nil
}

func openBytes(gcm cipher.AEAD, encrypted encryptedBytes, aad []byte) ([]byte, error) {
	if len(encrypted.Nonce) != gcm.NonceSize() {
		return nil, errOpen
	}
	return gcm.Open(nil, encrypted.Nonce, encrypted.Ciphertext, aad)
}
