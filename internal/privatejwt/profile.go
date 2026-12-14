package privatejwt

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	openshell "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
)

const (
	AnnotationPrefix         = "openshell.ai/credential-bridge/v1/"
	annotationRegistrationID = AnnotationPrefix + "registration_id"
	annotationCredentialKey  = AnnotationPrefix + "credential_key"

	DefaultAssertionTTL = 120 * time.Second
)

var knownAnnotations = map[string]struct{}{
	annotationRegistrationID: {},
	annotationCredentialKey:  {},
}

// Contract is the non-secret management contract declared by one reusable
// ProviderProfile. OAuth and Vault settings are supplied by the matched Bridge
// profile entry, not inherited from annotations.
type Contract struct {
	ProfileID      string
	RegistrationID string
	TokenEndpoint  string
	ClientID       string
	Audience       string
	Scope          string
	AssertionTTL   time.Duration
	RefreshBefore  time.Duration
	TokenTimeout   time.Duration
	CredentialKey  string
	Fingerprint    string
}

func ParseContract(profile *openshell.ProviderProfile) (Contract, error) {
	if profile == nil || strings.TrimSpace(profile.GetId()) == "" {
		return Contract{}, errors.New("provider profile ID is required")
	}
	annotations := profile.GetAnnotations()
	for key := range annotations {
		if strings.HasPrefix(key, AnnotationPrefix) {
			if _, ok := knownAnnotations[key]; !ok {
				return Contract{}, fmt.Errorf("unknown Bridge profile annotation %q", key)
			}
		}
	}
	get := func(key string) string { return strings.TrimSpace(annotations[key]) }
	registrationID := get(annotationRegistrationID)
	credentialKey := get(annotationCredentialKey)
	if !validIdentity(registrationID) {
		return Contract{}, errors.New("Bridge profile registration_id is required and invalid")
	}
	if credentialKey == "" || len(credentialKey) > 256 || strings.ContainsFunc(credentialKey, unicode.IsControl) {
		return Contract{}, errors.New("Bridge profile credential_key is required and invalid")
	}
	matched := -1
	for i, credential := range profile.GetCredentials() {
		for _, envVar := range credential.GetEnvVars() {
			if envVar == credentialKey {
				if matched >= 0 {
					return Contract{}, errors.New("Bridge profile credential_key maps to multiple credentials")
				}
				matched = i
			}
		}
	}
	if matched < 0 {
		return Contract{}, errors.New("Bridge profile credential_key is not declared by profile env_vars")
	}
	credential := profile.GetCredentials()[matched]
	if credential.GetRefresh() != nil || credential.GetTokenGrant() != nil {
		return Contract{}, errors.New("Bridge profile credential_key must be static and not Gateway-refresh-owned")
	}
	contract := Contract{
		ProfileID: profile.GetId(), RegistrationID: registrationID,
		CredentialKey: credentialKey,
	}
	contract.Fingerprint = contractFingerprint(contract)
	return contract, nil
}

func contractFingerprint(contract Contract) string {
	value, _ := json.Marshal(struct {
		RegistrationID, TokenEndpoint, ClientID, Audience, Scope, CredentialKey string
		AssertionTTL                                                            int64
	}{
		contract.RegistrationID, contract.TokenEndpoint, contract.ClientID,
		contract.Audience, contract.Scope, contract.CredentialKey, contract.AssertionTTL.Nanoseconds(),
	})
	digest := sha256.Sum256(value)
	return hex.EncodeToString(digest[:])
}

func validIdentity(value string) bool {
	return value != "" && len(value) <= 512 && strings.TrimSpace(value) == value && !strings.ContainsFunc(value, unicode.IsControl)
}
