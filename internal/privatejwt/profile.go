package privatejwt

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	openshell "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
)

const (
	AnnotationPrefix         = "openshell.ai/credential-bridge/v1/"
	annotationRegistrationID = AnnotationPrefix + "registration_id"
	annotationTokenEndpoint  = AnnotationPrefix + "token_endpoint"
	annotationClientID       = AnnotationPrefix + "client_id"
	annotationAudience       = AnnotationPrefix + "audience"
	annotationScope          = AnnotationPrefix + "scope"
	annotationAssertionTTL   = AnnotationPrefix + "assertion_ttl"
	annotationCredentialKey  = AnnotationPrefix + "credential_key"

	DefaultAssertionTTL = 120 * time.Second
	minAssertionTTL     = 30 * time.Second
	maxAssertionTTL     = 10 * time.Minute
)

var knownAnnotations = map[string]struct{}{
	annotationRegistrationID: {},
	annotationTokenEndpoint:  {},
	annotationClientID:       {},
	annotationAudience:       {},
	annotationScope:          {},
	annotationAssertionTTL:   {},
	annotationCredentialKey:  {},
}

// Contract is the non-secret behavior declared by one reusable ProviderProfile.
// Private key locators are deliberately not part of this type.
type Contract struct {
	ProfileID      string
	RegistrationID string
	TokenEndpoint  string
	ClientID       string
	Audience       string
	Scope          string
	AssertionTTL   time.Duration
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
	tokenEndpoint := get(annotationTokenEndpoint)
	clientID := get(annotationClientID)
	credentialKey := get(annotationCredentialKey)
	if !validIdentity(registrationID) {
		return Contract{}, errors.New("Bridge profile registration_id is required and invalid")
	}
	if err := validateHTTPSURL(tokenEndpoint); err != nil {
		return Contract{}, fmt.Errorf("Bridge profile token_endpoint: %w", err)
	}
	if clientID == "" || len(clientID) > 512 || strings.ContainsFunc(clientID, unicode.IsControl) {
		return Contract{}, errors.New("Bridge profile client_id is required and invalid")
	}
	if credentialKey == "" || len(credentialKey) > 256 || strings.ContainsFunc(credentialKey, unicode.IsControl) {
		return Contract{}, errors.New("Bridge profile credential_key is required and invalid")
	}
	assertionTTL := DefaultAssertionTTL
	if raw := get(annotationAssertionTTL); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil {
			return Contract{}, errors.New("Bridge profile assertion_ttl is invalid")
		}
		assertionTTL = parsed
	}
	if assertionTTL < minAssertionTTL || assertionTTL > maxAssertionTTL {
		return Contract{}, errors.New("Bridge profile assertion_ttl must be between 30s and 10m")
	}
	audience := get(annotationAudience)
	if audience == "" {
		audience = tokenEndpoint
	} else if err := validateHTTPSURL(audience); err != nil {
		return Contract{}, fmt.Errorf("Bridge profile audience: %w", err)
	}
	if len(get(annotationScope)) > 4096 || strings.ContainsFunc(get(annotationScope), unicode.IsControl) {
		return Contract{}, errors.New("Bridge profile scope is invalid")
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
		TokenEndpoint: tokenEndpoint, ClientID: clientID, Audience: audience,
		Scope: get(annotationScope), AssertionTTL: assertionTTL, CredentialKey: credentialKey,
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

func validateHTTPSURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed == nil || parsed.Scheme != "https" || parsed.Hostname() == "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" ||
		parsed.RawPath != "" || strings.ContainsAny(raw, "\r\n\t ") {
		return errors.New("must be an https URL without credentials, query, fragment or whitespace")
	}
	if port := parsed.Port(); port != "" {
		value, err := strconv.Atoi(port)
		if err != nil || value < 1 || value > 65535 {
			return errors.New("has an invalid port")
		}
	}
	return nil
}

func validIdentity(value string) bool {
	return value != "" && len(value) <= 512 && strings.TrimSpace(value) == value && !strings.ContainsFunc(value, unicode.IsControl)
}
