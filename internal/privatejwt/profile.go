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
	AnnotationPrefix        = "openshell.ai/credential-bridge/v1/"
	annotationKind          = AnnotationPrefix + "kind"
	annotationCredentialKey = AnnotationPrefix + "credential_key"
	annotationPrivateKeyRef = AnnotationPrefix + "private_key_ref"
	annotationAccessToken   = AnnotationPrefix + "access_token_ref"
	annotationTokenEndpoint = AnnotationPrefix + "token_endpoint"
	annotationClientID      = AnnotationPrefix + "client_id"
	annotationAudience      = AnnotationPrefix + "audience"
	annotationScope         = AnnotationPrefix + "scope"
	annotationAssertionTTL  = AnnotationPrefix + "assertion_ttl"
	annotationRefreshBefore = AnnotationPrefix + "refresh_before"
	annotationSourcePoll    = AnnotationPrefix + "source_poll_interval"
	annotationTokenTimeout  = AnnotationPrefix + "token_timeout"
	annotationSource        = AnnotationPrefix + "source"

	KindPrivateJWTRefresh = "private_jwt_refresh"

	DefaultAssertionTTL       = 120 * time.Second
	DefaultRefreshBefore      = 60 * time.Second
	DefaultSourcePollInterval = 60 * time.Second
	DefaultTokenTimeout       = 5 * time.Second
)

// ErrNotManaged means the profile does not opt in to Bridge private_key_jwt.
var ErrNotManaged = errors.New("profile is not Bridge-managed")

// Contract is the non-secret refresh contract declared on a ProviderProfile.
// Unknown annotations under the Bridge prefix are ignored.
type Contract struct {
	ProfileID          string
	SourceMode         string
	PrivateKeyRef      string
	AccessTokenRef     string
	TokenEndpoint      string
	ClientID           string
	Audience           string
	Scope              string
	AssertionTTL       time.Duration
	RefreshBefore      time.Duration
	SourcePollInterval time.Duration
	TokenTimeout       time.Duration
	CredentialKey      string
	Fingerprint        string
}

func ParseContract(profile *openshell.ProviderProfile) (Contract, error) {
	if profile == nil || strings.TrimSpace(profile.GetId()) == "" {
		return Contract{}, errors.New("provider profile ID is required")
	}
	annotations := profile.GetAnnotations()
	get := func(key string) string { return strings.TrimSpace(annotations[key]) }
	kind := get(annotationKind)
	if kind == "" || kind != KindPrivateJWTRefresh {
		return Contract{}, ErrNotManaged
	}
	credentialKey := get(annotationCredentialKey)
	privateKeyRef := get(annotationPrivateKeyRef)
	accessTokenRef := get(annotationAccessToken)
	tokenEndpoint := get(annotationTokenEndpoint)
	clientID := get(annotationClientID)
	if credentialKey == "" || len(credentialKey) > 256 || strings.ContainsFunc(credentialKey, unicode.IsControl) {
		return Contract{}, errors.New("Bridge profile credential_key is required and invalid")
	}
	if _, err := parseHCV(privateKeyRef); err != nil {
		return Contract{}, errors.New("Bridge profile private_key_ref is required and invalid")
	}
	if _, err := parseHCV(accessTokenRef); err != nil {
		return Contract{}, errors.New("Bridge profile access_token_ref is required and invalid")
	}
	if !validHTTPSURL(tokenEndpoint) {
		return Contract{}, errors.New("Bridge profile token_endpoint must be an https URL without credentials, query, fragment or whitespace")
	}
	if clientID == "" || len(clientID) > 512 || strings.ContainsFunc(clientID, unicode.IsControl) {
		return Contract{}, errors.New("Bridge profile client_id is required and invalid")
	}
	audience := get(annotationAudience)
	if audience == "" {
		audience = tokenEndpoint
	} else if !validHTTPSURL(audience) {
		return Contract{}, errors.New("Bridge profile audience must be an https URL without credentials, query, fragment or whitespace")
	}
	source := strings.ToLower(get(annotationSource))
	if source != "" && source != "vault" && source != "files" {
		return Contract{}, errors.New("Bridge profile source must be vault or files")
	}
	assertionTTL, err := parseDuration(get(annotationAssertionTTL), DefaultAssertionTTL)
	if err != nil {
		return Contract{}, fmt.Errorf("Bridge profile assertion_ttl is invalid: %w", err)
	}
	refreshBefore, err := parseDuration(get(annotationRefreshBefore), DefaultRefreshBefore)
	if err != nil {
		return Contract{}, fmt.Errorf("Bridge profile refresh_before is invalid: %w", err)
	}
	sourcePoll, err := parseDuration(get(annotationSourcePoll), DefaultSourcePollInterval)
	if err != nil {
		return Contract{}, fmt.Errorf("Bridge profile source_poll_interval is invalid: %w", err)
	}
	tokenTimeout, err := parseDuration(get(annotationTokenTimeout), DefaultTokenTimeout)
	if err != nil {
		return Contract{}, fmt.Errorf("Bridge profile token_timeout is invalid: %w", err)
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
	if privateKeyRef == accessTokenRef {
		return Contract{}, errors.New("Bridge profile private_key_ref and access_token_ref must differ")
	}
	contract := Contract{
		ProfileID:          profile.GetId(),
		SourceMode:         source,
		PrivateKeyRef:      privateKeyRef,
		AccessTokenRef:     accessTokenRef,
		TokenEndpoint:      tokenEndpoint,
		ClientID:           clientID,
		Audience:           audience,
		Scope:              get(annotationScope),
		AssertionTTL:       assertionTTL,
		RefreshBefore:      refreshBefore,
		SourcePollInterval: sourcePoll,
		TokenTimeout:       tokenTimeout,
		CredentialKey:      credentialKey,
	}
	contract.Fingerprint = contractFingerprint(contract)
	return contract, nil
}

func registrationFromContract(contract Contract, defaultSource string) Registration {
	source := contract.SourceMode
	if source == "" {
		source = defaultSource
	}
	if source == "" {
		source = "vault"
	}
	return Registration{
		ProfileID:          contract.ProfileID,
		ID:                 contract.ProfileID,
		SourceMode:         source,
		PrivateKeyRef:      contract.PrivateKeyRef,
		AccessTokenRef:     contract.AccessTokenRef,
		TokenEndpoint:      contract.TokenEndpoint,
		ClientID:           contract.ClientID,
		Audience:           contract.Audience,
		Scope:              contract.Scope,
		CredentialKey:      contract.CredentialKey,
		AssertionTTL:       contract.AssertionTTL,
		RefreshBefore:      contract.RefreshBefore,
		SourcePollInterval: contract.SourcePollInterval,
		TokenTimeout:       contract.TokenTimeout,
	}
}

func contractFingerprint(contract Contract) string {
	value, _ := json.Marshal(struct {
		SourceMode, PrivateKeyRef, AccessTokenRef, TokenEndpoint, ClientID, Audience, Scope, CredentialKey string
		AssertionTTL, RefreshBefore, SourcePollInterval, TokenTimeout                                      int64
	}{
		contract.SourceMode, contract.PrivateKeyRef, contract.AccessTokenRef, contract.TokenEndpoint,
		contract.ClientID, contract.Audience, contract.Scope, contract.CredentialKey,
		contract.AssertionTTL.Nanoseconds(), contract.RefreshBefore.Nanoseconds(),
		contract.SourcePollInterval.Nanoseconds(), contract.TokenTimeout.Nanoseconds(),
	})
	digest := sha256.Sum256(value)
	return hex.EncodeToString(digest[:])
}

func parseDuration(raw string, fallback time.Duration) (time.Duration, error) {
	if strings.TrimSpace(raw) == "" {
		return fallback, nil
	}
	value, err := time.ParseDuration(raw)
	if err != nil {
		return 0, errors.New("duration is invalid")
	}
	return value, nil
}

func parseHCV(raw string) (string, error) {
	if raw == "" || !strings.HasPrefix(raw, "hcv:") || strings.ContainsAny(raw, "\r\n\t ") {
		return "", errors.New("invalid hcv reference")
	}
	return raw, nil
}

func validHTTPSURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(raw, "\r\n\t ") {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	return true
}
