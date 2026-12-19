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
	AnnotationPrefix = "openshell.ai/credential-bridge/v1/"

	KindPrivateJWTRefresh = "private_jwt_refresh"

	DefaultAssertionTTL       = 120 * time.Second
	DefaultRefreshBefore      = 60 * time.Second
	DefaultSourcePollInterval = 60 * time.Second
	DefaultTokenTimeout       = 5 * time.Second
)

// ErrNotManaged means no credential on the profile opted in to Bridge private_jwt_refresh.
var ErrNotManaged = errors.New("profile is not Bridge-managed")

// Contract is one credentials[] entry that opted in to Bridge private_jwt_refresh.
// Native refresh.token_url/scopes/refresh_before are read from the credential.
// Annotations supply only fields OpenShell does not declare natively.
type Contract struct {
	ProfileID             string
	CredentialName        string
	CredentialKey         string
	EnvVars               []string
	SourceMode            string
	PrivateKeyRef         string
	AccessTokenRef        string
	TokenEndpoint         string
	ClientID              string
	Audience              string
	AssertionAlgorithm    string
	CertificateThumbprint string
	Scope                 string
	AssertionTTL          time.Duration
	RefreshBefore         time.Duration
	SourcePollInterval    time.Duration
	TokenTimeout          time.Duration
	InsecureSkipVerify    bool
	Fingerprint           string
}

func credentialAnnotation(name, field string) string {
	return AnnotationPrefix + "credentials." + name + "." + field
}

// ParseContracts returns one contract per EXTERNAL credential that opts in with
// credentials.<name>.kind=private_jwt_refresh. Other entries are skipped.
func ParseContracts(profile *openshell.ProviderProfile) ([]Contract, []error) {
	if profile == nil || strings.TrimSpace(profile.GetId()) == "" {
		return nil, []error{errors.New("provider profile ID is required")}
	}
	annotations := profile.GetAnnotations()
	seenNames := make(map[string]struct{})
	seenEnv := make(map[string]string)
	var contracts []Contract
	var rejected []error
	for _, credential := range profile.GetCredentials() {
		name := strings.TrimSpace(credential.GetName())
		if name == "" {
			continue
		}
		kind := strings.TrimSpace(annotations[credentialAnnotation(name, "kind")])
		if kind != KindPrivateJWTRefresh {
			continue
		}
		refresh := credential.GetRefresh()
		external := refresh != nil && refresh.GetStrategy() == openshell.ProviderCredentialRefreshStrategy_PROVIDER_CREDENTIAL_REFRESH_STRATEGY_EXTERNAL
		if !external {
			rejected = append(rejected, fmt.Errorf("credential %q: refresh.strategy must be EXTERNAL", name))
			continue
		}
		if credential.GetTokenGrant() != nil {
			rejected = append(rejected, fmt.Errorf("credential %q: token_grant is not supported for private_jwt_refresh", name))
			continue
		}
		if _, ok := seenNames[name]; ok {
			rejected = append(rejected, fmt.Errorf("credential %q is duplicated", name))
			continue
		}
		seenNames[name] = struct{}{}
		contract, err := parseCredentialContract(profile.GetId(), credential, annotations)
		if err != nil {
			rejected = append(rejected, fmt.Errorf("credential %q: %w", name, err))
			continue
		}
		conflict := false
		for _, envVar := range contract.EnvVars {
			if owner, ok := seenEnv[envVar]; ok {
				rejected = append(rejected, fmt.Errorf("credential %q env var %q already used by %q", name, envVar, owner))
				conflict = true
				break
			}
		}
		if conflict {
			continue
		}
		for _, envVar := range contract.EnvVars {
			seenEnv[envVar] = name
		}
		contracts = append(contracts, contract)
	}
	return contracts, rejected
}

func parseCredentialContract(profileID string, credential *openshell.ProviderProfileCredential, annotations map[string]string) (Contract, error) {
	name := strings.TrimSpace(credential.GetName())
	if name == "" || len(name) > 256 || strings.ContainsFunc(name, unicode.IsControl) || strings.ContainsAny(name, " \t\r\n.") {
		return Contract{}, errors.New("credential name is invalid")
	}
	get := func(field string) string { return strings.TrimSpace(annotations[credentialAnnotation(name, field)]) }
	privateKeyRef := get("private_key_ref")
	accessTokenRef := get("access_token_ref")
	clientID := get("client_id")
	if _, err := parseHCV(privateKeyRef); err != nil {
		return Contract{}, errors.New("private_key_ref is required and invalid")
	}
	if _, err := parseHCV(accessTokenRef); err != nil {
		return Contract{}, errors.New("access_token_ref is required and invalid")
	}
	if privateKeyRef == accessTokenRef {
		return Contract{}, errors.New("private_key_ref and access_token_ref must differ")
	}
	if clientID == "" || len(clientID) > 512 || strings.ContainsFunc(clientID, unicode.IsControl) {
		return Contract{}, errors.New("client_id is required and invalid")
	}
	refresh := credential.GetRefresh()
	tokenURL := strings.TrimSpace(refresh.GetTokenUrl())
	if !validHTTPSURL(tokenURL) {
		return Contract{}, errors.New("refresh.token_url must be an https URL without credentials, query, fragment or whitespace")
	}
	audience := get("audience")
	if audience == "" {
		audience = tokenURL
	} else if !validHTTPSURL(audience) {
		return Contract{}, errors.New("audience must be an https URL without credentials, query, fragment or whitespace")
	}
	algorithm, thumbprint := get("assertion_algorithm"), get("certificate_thumbprint")
	if err := validateAssertionConfig(algorithm, thumbprint); err != nil {
		return Contract{}, err
	}
	source := strings.ToLower(get("source"))
	if source != "" && source != "vault" && source != "files" {
		return Contract{}, errors.New("source must be vault or files")
	}
	assertionTTL, err := parseDuration(get("assertion_ttl"), DefaultAssertionTTL)
	if err != nil {
		return Contract{}, fmt.Errorf("assertion_ttl is invalid: %w", err)
	}
	refreshBefore := DefaultRefreshBefore
	if refresh.GetRefreshBefore() != nil {
		refreshBefore = refresh.GetRefreshBefore().AsDuration()
		if refreshBefore <= 0 {
			return Contract{}, errors.New("refresh.refresh_before is invalid")
		}
	}
	sourcePoll, err := parseDuration(get("source_poll_interval"), DefaultSourcePollInterval)
	if err != nil {
		return Contract{}, fmt.Errorf("source_poll_interval is invalid: %w", err)
	}
	tokenTimeout, err := parseDuration(get("token_timeout"), DefaultTokenTimeout)
	if err != nil {
		return Contract{}, fmt.Errorf("token_timeout is invalid: %w", err)
	}
	insecure, err := parseBool(get("insecure_skip_verify"), false)
	if err != nil {
		return Contract{}, fmt.Errorf("insecure_skip_verify is invalid: %w", err)
	}
	envVars := make([]string, 0, len(credential.GetEnvVars()))
	seen := make(map[string]struct{})
	for _, envVar := range credential.GetEnvVars() {
		envVar = strings.TrimSpace(envVar)
		if envVar == "" || len(envVar) > 256 || strings.ContainsFunc(envVar, unicode.IsControl) {
			return Contract{}, errors.New("env_vars contain an invalid name")
		}
		if _, ok := seen[envVar]; ok {
			continue
		}
		seen[envVar] = struct{}{}
		envVars = append(envVars, envVar)
	}
	if len(envVars) == 0 {
		return Contract{}, errors.New("env_vars is required")
	}
	contract := Contract{
		ProfileID:             profileID,
		CredentialName:        name,
		CredentialKey:         envVars[0],
		EnvVars:               envVars,
		SourceMode:            source,
		PrivateKeyRef:         privateKeyRef,
		AccessTokenRef:        accessTokenRef,
		TokenEndpoint:         tokenURL,
		ClientID:              clientID,
		Audience:              audience,
		AssertionAlgorithm:    algorithm,
		CertificateThumbprint: thumbprint,
		Scope:                 strings.Join(refresh.GetScopes(), " "),
		AssertionTTL:          assertionTTL,
		RefreshBefore:         refreshBefore,
		SourcePollInterval:    sourcePoll,
		TokenTimeout:          tokenTimeout,
		InsecureSkipVerify:    insecure,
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
		ProfileID:             contract.ProfileID,
		ID:                    contract.CredentialName,
		SourceMode:            source,
		PrivateKeyRef:         contract.PrivateKeyRef,
		AccessTokenRef:        contract.AccessTokenRef,
		TokenEndpoint:         contract.TokenEndpoint,
		ClientID:              contract.ClientID,
		Audience:              contract.Audience,
		AssertionAlgorithm:    contract.AssertionAlgorithm,
		CertificateThumbprint: contract.CertificateThumbprint,
		Scope:                 contract.Scope,
		CredentialKey:         contract.CredentialKey,
		AssertionTTL:          contract.AssertionTTL,
		RefreshBefore:         contract.RefreshBefore,
		SourcePollInterval:    contract.SourcePollInterval,
		TokenTimeout:          contract.TokenTimeout,
	}
}

func contractFingerprint(contract Contract) string {
	value, _ := json.Marshal(struct {
		CredentialName, CredentialKey, SourceMode, PrivateKeyRef, AccessTokenRef, TokenEndpoint, ClientID, Audience, Scope, AssertionAlgorithm, CertificateThumbprint string
		EnvVars                                                                                                                                                       []string
		AssertionTTL, RefreshBefore, SourcePollInterval, TokenTimeout                                                                                                 int64
		InsecureSkipVerify                                                                                                                                            bool
	}{
		contract.CredentialName, contract.CredentialKey, contract.SourceMode, contract.PrivateKeyRef, contract.AccessTokenRef,
		contract.TokenEndpoint, contract.ClientID, contract.Audience, contract.Scope, contract.AssertionAlgorithm, contract.CertificateThumbprint, contract.EnvVars,
		contract.AssertionTTL.Nanoseconds(), contract.RefreshBefore.Nanoseconds(),
		contract.SourcePollInterval.Nanoseconds(), contract.TokenTimeout.Nanoseconds(),
		contract.InsecureSkipVerify,
	})
	digest := sha256.Sum256(value)
	return hex.EncodeToString(digest[:])
}

func parseBool(raw string, fallback bool) (bool, error) {
	if strings.TrimSpace(raw) == "" {
		return fallback, nil
	}
	value, err := strconv.ParseBool(strings.TrimSpace(raw))
	if err != nil {
		return false, errors.New("must be a boolean")
	}
	return value, nil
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
