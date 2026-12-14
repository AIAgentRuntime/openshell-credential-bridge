// Package config loads the driver's explicit, strictly validated YAML configuration.
package config

import (
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/hcv"
	"go.yaml.in/yaml/v3"
)

// Config contains only deployment configuration, never Vault credentials.
type Config struct {
	Reader        Reader              `yaml:"reader"`
	Vault         Vault               `yaml:"vault"`
	Server        Server              `yaml:"server"`
	Cache         Cache               `yaml:"cache"`
	Storage       Storage             `yaml:"storage"`
	PrivateKeyJWT PrivateKeyJWTConfig `yaml:"privateKeyJWT"`
}

// PrivateKeyJWTConfig contains complete profile entries and workspace Gateway
// discovery targets. It never contains provider-instance identity or token state.
type PrivateKeyJWTConfig struct {
	Profiles                 []PrivateKeyJWTProfile   `yaml:"profiles"`
	Workspaces               []PrivateKeyJWTWorkspace `yaml:"workspaces"`
	GatewayCredentialDriver  string                   `yaml:"gatewayCredentialDriver"`
	GatewayCredentialRuntime bool                     `yaml:"gatewayCredentialRuntime"`
}

type PrivateKeyJWTProfile struct {
	ProfileID          string        `yaml:"profileID"`
	RegistrationID     string        `yaml:"registrationID"`
	Source             string        `yaml:"source"`
	PrivateKeyRef      string        `yaml:"privateKeyRef"`
	TokenEndpoint      string        `yaml:"tokenEndpoint"`
	ClientID           string        `yaml:"clientID"`
	Audience           string        `yaml:"audience"`
	Scopes             []string      `yaml:"scopes"`
	CredentialKey      string        `yaml:"credentialKey"`
	AccessTokenRef     string        `yaml:"accessTokenRef"`
	AssertionTTL       time.Duration `yaml:"assertionTTL"`
	RefreshBefore      time.Duration `yaml:"refreshBefore"`
	SourcePollInterval time.Duration `yaml:"sourcePollInterval"`
	TokenTimeout       time.Duration `yaml:"tokenTimeout"`
}

type PrivateKeyJWTWorkspace struct {
	Name         string               `yaml:"name"`
	PollInterval time.Duration        `yaml:"pollInterval"`
	Gateway      PrivateKeyJWTGateway `yaml:"gateway"`
}

type PrivateKeyJWTGateway struct {
	Target          string        `yaml:"target"`
	CAFile          string        `yaml:"caFile"`
	ServerName      string        `yaml:"serverName"`
	BearerTokenFile string        `yaml:"bearerTokenFile"`
	Timeout         time.Duration `yaml:"timeout"`
}

type Reader struct {
	Backend string      `yaml:"backend"`
	Files   FilesReader `yaml:"files"`
}

type FilesReader struct {
	MountRoots []string      `yaml:"mountRoots"`
	Mappings   []FileMapping `yaml:"mappings"`
}

type FileMapping struct {
	Mount string `yaml:"mount"`
	Path  string `yaml:"path"`
	Key   string `yaml:"key"`
	File  string `yaml:"file"`
}

type Vault struct {
	Address              string           `yaml:"address"`
	Namespace            string           `yaml:"namespace"`
	AllowedPrefixes      []backend.Prefix `yaml:"allowedPrefixes"`
	WriteAllowedPrefixes []backend.Prefix `yaml:"writeAllowedPrefixes"`
	Auth                 Auth             `yaml:"auth"`
	TLS                  TLS              `yaml:"tls"`
	Timeout              time.Duration    `yaml:"timeout"`
	FailFast             bool             `yaml:"failFast"`
	Retry                Retry            `yaml:"retry"`
}

// Retry bounds the shared authentication backoff, including jitter.
type Retry struct {
	InitialInterval time.Duration `yaml:"initialInterval"`
	MaxInterval     time.Duration `yaml:"maxInterval"`
	Multiplier      float64       `yaml:"multiplier"`
	Jitter          float64       `yaml:"jitter"`
}

type Auth struct {
	Method  string `yaml:"method"`
	Mount   string `yaml:"mount"`
	Role    string `yaml:"role"`
	JWTPath string `yaml:"jwtPath"`
	// Roles maps a workspace to the Vault role it authenticates as, so Vault
	// enforces per-workspace authorization with its own policies. A workspace
	// absent from the map uses Role.
	Roles map[string]string `yaml:"roles"`
}

type TLS struct {
	CAFile string `yaml:"caFile"`
}

type Server struct {
	SocketPath     string `yaml:"socketPath"`
	MetricsAddress string `yaml:"metricsAddress"`
	// AdminAddress serves the tenant-mapping management API. Empty disables it.
	AdminAddress string `yaml:"adminAddress"`
	// AdminTokenFile is a read-only file whose content is the bearer token
	// required by the management API. Required when AdminAddress is set;
	// startup fails when it is missing or empty (fail closed).
	AdminTokenFile string `yaml:"adminTokenFile"`
	LogLevel       string `yaml:"logLevel"`
}

type Cache struct {
	TTL        time.Duration `yaml:"ttl"`
	MaxEntries int           `yaml:"maxEntries"`
}

type Storage struct {
	Backend      string     `yaml:"backend"`
	AllowManaged bool       `yaml:"allowManaged"`
	SQLite       SQLite     `yaml:"sqlite"`
	Postgres     Postgres   `yaml:"postgres"`
	Encryption   Encryption `yaml:"encryption"`
}

type SQLite struct {
	Path string `yaml:"path"`
}

type Postgres struct {
	DSNFile string `yaml:"dsnFile"`
}

type Encryption struct {
	KEKFile string `yaml:"kekFile"`
	KEKID   string `yaml:"kekId"`
}

func defaults() Config {
	return Config{
		Vault: Vault{Timeout: 5 * time.Second,
			Retry: Retry{InitialInterval: time.Second, MaxInterval: time.Minute, Multiplier: 2, Jitter: 0.2},
			Auth: Auth{
				Method: "kubernetes", Mount: "kubernetes",
				JWTPath: "/var/run/secrets/kubernetes.io/serviceaccount/token",
			}},
		Reader: Reader{Backend: "vault"},
		Server: Server{SocketPath: "/run/openshell/credential-bridge.sock", MetricsAddress: "127.0.0.1:9090", LogLevel: "info"},
		Cache:  Cache{TTL: time.Minute, MaxEntries: 256},
		Storage: Storage{
			Backend: "sqlite", SQLite: SQLite{Path: "/data/credentials.db"},
			Encryption: Encryption{KEKFile: "/etc/credentials/kek", KEKID: "v1"},
		},
	}
}

// Load reads exactly one YAML document. Unknown fields and invalid values fail
// closed; parser errors are redacted because YAML can contain accidental secrets.
func Load(path string) (Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return Config{}, errors.New("cannot open configuration")
	}
	defer f.Close()
	var document yaml.Node
	dec := yaml.NewDecoder(f)
	if err := dec.Decode(&document); err != nil || len(document.Content) != 1 ||
		!matchesSchema(document.Content[0], reflect.TypeOf(Config{})) {
		return Config{}, errors.New("invalid configuration document")
	}
	cfg := defaults()
	if err := document.Content[0].Decode(&cfg); err != nil {
		return Config{}, errors.New("invalid configuration document")
	}
	cfg.PrivateKeyJWT.applyDefaults()
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return Config{}, errors.New("configuration must contain exactly one document")
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks a fully populated configuration; defaults are applied by Load.
func (c Config) Validate() error {
	switch c.Reader.Backend {
	case "vault":
		if len(c.Reader.Files.MountRoots) != 0 || len(c.Reader.Files.Mappings) != 0 {
			return errors.New("reader.files requires reader.backend files")
		}
		if err := c.Vault.Validate(); err != nil {
			return err
		}
	case "files":
		if err := c.Reader.Files.Validate(); err != nil {
			return err
		}
		if err := validateAllowedPrefixes(c.Vault.AllowedPrefixes); err != nil {
			return err
		}
	default:
		return errors.New("reader.backend must be vault or files")
	}
	switch c.Server.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return errors.New("server.logLevel must be debug, info, warn or error")
	}
	if !absoluteFile(c.Server.SocketPath) {
		return errors.New("server.socketPath must be an absolute file path")
	}
	if c.Server.MetricsAddress != "" {
		host, port, err := net.SplitHostPort(c.Server.MetricsAddress)
		n, portErr := strconv.Atoi(port)
		if err != nil || portErr != nil || n < 1 || n > 65535 || net.ParseIP(host) == nil {
			return errors.New("server.metricsAddress must be an IP:port or empty to disable")
		}
	}
	if c.Server.AdminAddress != "" && !absoluteFile(c.Server.AdminTokenFile) {
		return errors.New("server.adminTokenFile must be set when adminAddress is: the management API never runs unauthenticated")
	}
	if c.Cache.TTL < 0 {
		return errors.New("cache.ttl must not be negative")
	}
	if c.Cache.TTL > 0 && c.Cache.MaxEntries <= 0 {
		return errors.New("cache.maxEntries must be positive when caching is enabled")
	}
	if !absoluteFile(c.Storage.Encryption.KEKFile) {
		return errors.New("storage.encryption.kekFile must be an absolute file path")
	}
	var storagePath string
	switch c.Storage.Backend {
	case "sqlite":
		if !absoluteFile(c.Storage.SQLite.Path) {
			return errors.New("storage.sqlite.path must be an absolute file path")
		}
		storagePath = c.Storage.SQLite.Path
	case "postgres":
		if !absoluteFile(c.Storage.Postgres.DSNFile) {
			return errors.New("storage.postgres.dsnFile must be an absolute file path")
		}
		storagePath = c.Storage.Postgres.DSNFile
	case "memory":
		// No path: the store lives in the process heap and dies with it.
		storagePath = ""
	default:
		return errors.New("storage.backend must be sqlite, postgres or memory")
	}
	if storagePath == c.Storage.Encryption.KEKFile || storagePath == c.Server.SocketPath ||
		c.Storage.Encryption.KEKFile == c.Server.SocketPath {
		return errors.New("storage configuration paths, KEK and socket must be distinct")
	}
	if id := c.Storage.Encryption.KEKID; len(id) > 64 || !safePath(id) || strings.Contains(id, "/") {
		return errors.New("storage.encryption.kekId must be a nonempty key identifier")
	}
	if err := c.PrivateKeyJWT.Validate(); err != nil {
		return err
	}
	return c.validatePrivateKeyJWTBoundary()
}

func (c Config) validatePrivateKeyJWTBoundary() error {
	if len(c.PrivateKeyJWT.Profiles) == 0 {
		if c.PrivateKeyJWT.GatewayCredentialDriver != "" || c.PrivateKeyJWT.GatewayCredentialRuntime {
			return errors.New("gateway credential runtime settings require privateKeyJWT profiles")
		}
		return nil
	}
	if err := c.Vault.Validate(); err != nil {
		return fmt.Errorf("privateKeyJWT Vault output configuration: %w", err)
	}
	if c.Storage.AllowManaged {
		return errors.New("storage.allowManaged must remain false when privateKeyJWT is configured")
	}
	if c.PrivateKeyJWT.GatewayCredentialDriver != "credential-bridge" || !c.PrivateKeyJWT.GatewayCredentialRuntime {
		return errors.New("privateKeyJWT requires gatewayCredentialDriver=credential-bridge and gatewayCredentialRuntime=true")
	}
	if len(c.Vault.WriteAllowedPrefixes) == 0 {
		return errors.New("vault.writeAllowedPrefixes is required when privateKeyJWT is configured")
	}
	outputReferences := make(map[string]string, len(c.PrivateKeyJWT.Profiles))
	for i, registration := range c.PrivateKeyJWT.Profiles {
		privateKey, _ := hcv.ParseReference(registration.PrivateKeyRef)
		if registration.Source != c.Reader.Backend {
			return fmt.Errorf("privateKeyJWT.profiles[%d].source %q must match reader.backend %q", i, registration.Source, c.Reader.Backend)
		}
		if registration.Source == "files" && !fileMappingExists(c.Reader.Files, privateKey) {
			return fmt.Errorf("privateKeyJWT.profiles[%d].privateKeyRef is not mapped by reader.files", i)
		}
		if registration.Source == "vault" {
			if _, err := hcv.AuthorizeReference(registration.PrivateKeyRef, "", c.Vault.AllowedPrefixes, nil); err != nil {
				return fmt.Errorf("privateKeyJWT.profiles[%d].privateKeyRef is not read-allowed", i)
			}
		}
		accessToken, err := hcv.AuthorizeReference(registration.AccessTokenRef, "", c.Vault.AllowedPrefixes, nil)
		if err != nil {
			return fmt.Errorf("privateKeyJWT.profiles[%d].accessTokenRef is not read-allowed", i)
		}
		if c.Reader.Backend == "files" && !fileMappingExists(c.Reader.Files, accessToken) {
			return fmt.Errorf("privateKeyJWT.profiles[%d].accessTokenRef is not mapped by reader.files", i)
		}
		if _, exists := outputReferences[referenceIdentity(accessToken)]; exists {
			return fmt.Errorf("privateKeyJWT.profiles[%d].accessTokenRef is shared across profiles", i)
		}
		outputReferences[referenceIdentity(accessToken)] = registration.ProfileID
		if _, err := hcv.AuthorizeReference(registration.AccessTokenRef, "", c.Vault.WriteAllowedPrefixes, nil); err != nil {
			return fmt.Errorf("privateKeyJWT.profiles[%d].accessTokenRef is not write-allowed", i)
		}
		if privateKey.Mount == accessToken.Mount && privateKey.Path == accessToken.Path && privateKey.Key == accessToken.Key {
			return fmt.Errorf("privateKeyJWT.profiles[%d] input and output references must differ", i)
		}
		if privateKey.Key == accessToken.Key {
			return fmt.Errorf("privateKeyJWT.profiles[%d] input and output fields must differ", i)
		}
	}
	return nil
}

func referenceIdentity(ref backend.Reference) string {
	return ref.Mount + "\x00" + ref.Path + "\x00" + ref.Key
}

func fileMappingExists(files FilesReader, ref backend.Reference) bool {
	for _, mapping := range files.Mappings {
		if mapping.Mount == ref.Mount && mapping.Path == ref.Path && mapping.Key == ref.Key {
			return true
		}
	}
	return false
}

func (f FilesReader) Validate() error {
	if len(f.MountRoots) == 0 {
		return errors.New("reader.files.mountRoots must not be empty")
	}
	roots := make(map[string]bool, len(f.MountRoots))
	for _, root := range f.MountRoots {
		if !absoluteFile(root) || roots[root] {
			return errors.New("reader.files.mountRoots must contain distinct absolute directory paths")
		}
		roots[root] = true
	}
	if len(f.Mappings) == 0 {
		return errors.New("reader.files.mappings must not be empty")
	}
	mapped := make(map[string]bool, len(f.Mappings))
	for _, mapping := range f.Mappings {
		if !safePath(mapping.Mount) || !safePath(mapping.Path) || !safeSegment(mapping.Key) || !absoluteFile(mapping.File) {
			return errors.New("reader.files.mappings requires safe mount, path and key values and an absolute file path")
		}
		if strings.Contains(mapping.Mount, "/data/") || strings.HasSuffix(mapping.Mount, "/data") {
			return errors.New("reader.files.mappings.mount cannot contain /data/ or end with /data; use a different mount name because hcv references split at the first /data/")
		}
		id := mapping.Mount + "\x00" + mapping.Path + "\x00" + mapping.Key
		if mapped[id] {
			return errors.New("reader.files.mappings must not contain duplicate references")
		}
		mapped[id] = true
		inside := false
		for root := range roots {
			rel, err := filepath.Rel(root, mapping.File)
			if err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel) {
				inside = true
				break
			}
		}
		if !inside {
			return errors.New("reader.files mapping file must be below a configured mount root")
		}
	}
	return nil
}

func validateAllowedPrefixes(prefixes []backend.Prefix) error {
	for _, scope := range prefixes {
		prefix := strings.TrimSuffix(scope.Prefix, "/")
		if !safePath(scope.Mount) || (scope.Prefix != "" && scope.Prefix != "*" && !safePath(prefix)) {
			return errors.New("vault.allowedPrefixes requires a safe mount and an exact path, directory prefix, empty string or *")
		}
	}
	return nil
}

// Validate checks Vault configuration without consulting environment variables.
func (v Vault) Validate() error {
	u, err := url.Parse(v.Address)
	if err != nil || u == nil || u.Opaque != "" || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(v.Address, "#") ||
		u.RawPath != "" || strings.ContainsAny(v.Address, "\r\n\t ") {
		return errors.New("vault.address must be an http(s) server URL without credentials, query or fragment")
	}
	// An enterprise Vault can sit behind an extra API path prefix. The SDK joins
	// addr.Path ahead of the /v1 it adds itself, so the prefix travels in the
	// address. Segments must be safe relative paths, and a leading v1 would
	// double the SDK's own /v1.
	if prefix := strings.Trim(u.Path, "/"); prefix != "" {
		for part := range strings.SplitSeq(prefix, "/") {
			if !safePath(part) {
				return errors.New("vault.address path must be a safe relative prefix")
			}
		}
		if strings.SplitN(prefix, "/", 2)[0] == "v1" {
			return errors.New("vault.address must not include /v1; the client adds it")
		}
	}
	if !validHost(u.Hostname()) || (strings.Contains(u.Host, "[") && net.ParseIP(u.Hostname()) == nil) {
		return errors.New("vault.address has an invalid host")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return errors.New("vault.address must use https")
	}
	if u.Scheme == "http" {
		ip := net.ParseIP(u.Hostname())
		if !strings.EqualFold(u.Hostname(), "localhost") && (ip == nil || !ip.IsLoopback()) {
			return errors.New("unencrypted Vault connections are restricted to loopback")
		}
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return errors.New("vault.address has an invalid port")
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return errors.New("vault.address has an invalid port")
	}
	if v.Namespace != "" && !safePath(v.Namespace) {
		return errors.New("vault.namespace must be a safe relative path")
	}
	if err := validateAllowedPrefixes(v.AllowedPrefixes); err != nil {
		return err
	}
	if err := validateAllowedPrefixes(v.WriteAllowedPrefixes); err != nil {
		return err
	}
	if v.Timeout <= 0 {
		return errors.New("vault.timeout must be positive")
	}
	r := v.Retry
	if r.InitialInterval <= 0 || r.MaxInterval < r.InitialInterval ||
		math.IsNaN(r.Multiplier) || math.IsInf(r.Multiplier, 0) || r.Multiplier < 1 ||
		math.IsNaN(r.Jitter) || math.IsInf(r.Jitter, 0) || r.Jitter < 0 || r.Jitter >= 1 {
		return errors.New("vault.retry requires positive ordered intervals, finite multiplier >= 1 and jitter in [0,1)")
	}
	if v.Auth.Method != "kubernetes" {
		return errors.New("vault.auth.method must be kubernetes")
	}
	if !safePath(v.Auth.Mount) {
		return errors.New("vault.auth.mount must be a safe relative path")
	}
	if v.Auth.Role == "" || strings.TrimSpace(v.Auth.Role) != v.Auth.Role || strings.ContainsFunc(v.Auth.Role, unicode.IsControl) {
		return errors.New("vault.auth.role is required and must not contain surrounding whitespace or control characters")
	}
	if len(v.Auth.Roles) > maxWorkspaceRoles {
		return errors.New("vault.auth.roles has too many entries")
	}
	for workspace, role := range v.Auth.Roles {
		if !validIdentity(workspace) {
			return errors.New("vault.auth.roles keys must be nonempty workspaces without control characters")
		}
		if role == "" || strings.TrimSpace(role) != role || strings.ContainsFunc(role, unicode.IsControl) {
			return errors.New("vault.auth.roles values must be nonempty roles without surrounding whitespace or control characters")
		}
	}
	if !absoluteFile(v.Auth.JWTPath) {
		return errors.New("vault.auth.jwtPath must be an absolute file path")
	}
	if v.TLS.CAFile != "" && !absoluteFile(v.TLS.CAFile) {
		return errors.New("vault.tls.caFile must be an absolute file path")
	}
	return nil
}

const (
	defaultPrivateKeyJWTPollInterval    = 60 * time.Second
	defaultPrivateJWTAssertionTTL       = 120 * time.Second
	defaultPrivateJWTRefreshBefore      = 60 * time.Second
	defaultPrivateJWTSourcePollInterval = 60 * time.Second
	defaultPrivateJWTTokenTimeout       = 5 * time.Second
	defaultPrivateKeyJWTGatewayTimeout  = 5 * time.Second
	maxPrivateKeyJWTRegistrations       = 128
	maxPrivateKeyJWTWorkspaces          = 128
)

func (c *PrivateKeyJWTConfig) applyDefaults() {
	for i := range c.Profiles {
		if c.Profiles[i].AssertionTTL == 0 {
			c.Profiles[i].AssertionTTL = defaultPrivateJWTAssertionTTL
		}
		if c.Profiles[i].RefreshBefore == 0 {
			c.Profiles[i].RefreshBefore = defaultPrivateJWTRefreshBefore
		}
		if c.Profiles[i].SourcePollInterval == 0 {
			c.Profiles[i].SourcePollInterval = defaultPrivateJWTSourcePollInterval
		}
		if c.Profiles[i].TokenTimeout == 0 {
			c.Profiles[i].TokenTimeout = defaultPrivateJWTTokenTimeout
		}
	}
	for i := range c.Workspaces {
		if c.Workspaces[i].PollInterval == 0 {
			c.Workspaces[i].PollInterval = defaultPrivateKeyJWTPollInterval
		}
		if c.Workspaces[i].Gateway.Timeout == 0 {
			c.Workspaces[i].Gateway.Timeout = defaultPrivateKeyJWTGatewayTimeout
		}
	}
}

func (c PrivateKeyJWTConfig) Validate() error {
	if len(c.Profiles) > maxPrivateKeyJWTRegistrations {
		return errors.New("privateKeyJWT.profiles has too many entries")
	}
	if len(c.Workspaces) > maxPrivateKeyJWTWorkspaces {
		return errors.New("privateKeyJWT.workspaces has too many entries")
	}
	seenProfiles := make(map[string]struct{}, len(c.Profiles))
	for i, registration := range c.Profiles {
		if registration.Source != "vault" && registration.Source != "files" {
			return fmt.Errorf("privateKeyJWT.profiles[%d].source must be vault or files", i)
		}
		if !validIdentity(registration.ProfileID) {
			return fmt.Errorf("privateKeyJWT.profiles[%d].profileID is invalid", i)
		}
		if !validIdentity(registration.RegistrationID) {
			return fmt.Errorf("privateKeyJWT.profiles[%d].registrationID is invalid", i)
		}
		if _, exists := seenProfiles[registration.ProfileID]; exists {
			return fmt.Errorf("privateKeyJWT profileID %q is duplicated", registration.ProfileID)
		}
		seenProfiles[registration.ProfileID] = struct{}{}
		if _, err := hcv.ParseReference(registration.PrivateKeyRef); err != nil {
			return fmt.Errorf("privateKeyJWT.profiles[%d].privateKeyRef is invalid", i)
		}
		if _, err := hcv.ParseReference(registration.AccessTokenRef); err != nil {
			return fmt.Errorf("privateKeyJWT.profiles[%d].accessTokenRef is invalid", i)
		}
		if err := validatePrivateJWTRegistration(registration); err != nil {
			return fmt.Errorf("privateKeyJWT.profiles[%d]: %w", i, err)
		}
	}
	if len(c.Profiles) != 0 && len(c.Workspaces) == 0 {
		return errors.New("privateKeyJWT.workspaces is required when profiles are configured")
	}
	seenWorkspaces := make(map[string]struct{}, len(c.Workspaces))
	for i, workspace := range c.Workspaces {
		if !validIdentity(workspace.Name) {
			return fmt.Errorf("privateKeyJWT.workspaces[%d].name is invalid", i)
		}
		if _, exists := seenWorkspaces[workspace.Name]; exists {
			return fmt.Errorf("privateKeyJWT workspace %q is duplicated", workspace.Name)
		}
		seenWorkspaces[workspace.Name] = struct{}{}
		if workspace.PollInterval < time.Second || workspace.PollInterval > 24*time.Hour {
			return fmt.Errorf("privateKeyJWT.workspaces[%d].pollInterval must be between 1s and 24h", i)
		}
		if err := validateGateway(workspace.Gateway); err != nil {
			return fmt.Errorf("privateKeyJWT.workspaces[%d].gateway: %w", i, err)
		}
	}
	return nil
}

func validatePrivateJWTRegistration(registration PrivateKeyJWTProfile) error {
	if !validHTTPSURL(registration.TokenEndpoint) {
		return errors.New("tokenEndpoint must be an https URL without credentials, query, fragment or whitespace")
	}
	if registration.ClientID == "" || len(registration.ClientID) > 512 || strings.ContainsFunc(registration.ClientID, unicode.IsControl) {
		return errors.New("clientID is required and invalid")
	}
	if registration.Audience == "" {
		return errors.New("audience is required")
	}
	if !validHTTPSURL(registration.Audience) {
		return errors.New("audience must be an https URL without credentials, query, fragment or whitespace")
	}
	if registration.CredentialKey == "" || len(registration.CredentialKey) > 256 || strings.ContainsFunc(registration.CredentialKey, unicode.IsControl) {
		return errors.New("credentialKey is required and invalid")
	}
	if len(registration.Scopes) > 64 {
		return errors.New("scopes has too many entries")
	}
	var scopeBytes int
	for _, scope := range registration.Scopes {
		if scope == "" || strings.TrimSpace(scope) != scope || strings.ContainsFunc(scope, unicode.IsControl) {
			return errors.New("scopes must contain nonempty values without whitespace or control characters")
		}
		scopeBytes += len(scope)
	}
	if scopeBytes > 4096 {
		return errors.New("scopes are too long")
	}
	if registration.AssertionTTL < 30*time.Second || registration.AssertionTTL > 10*time.Minute {
		return errors.New("assertionTTL must be between 30s and 10m")
	}
	if registration.RefreshBefore < time.Second || registration.RefreshBefore > 24*time.Hour {
		return errors.New("refreshBefore must be between 1s and 24h")
	}
	if registration.SourcePollInterval < time.Second || registration.SourcePollInterval > 24*time.Hour {
		return errors.New("sourcePollInterval must be between 1s and 24h")
	}
	if registration.TokenTimeout < 100*time.Millisecond || registration.TokenTimeout > 30*time.Second {
		return errors.New("tokenTimeout must be between 100ms and 30s")
	}
	return nil
}

func validHTTPSURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		strings.ContainsAny(raw, "\r\n\t ") {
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

func validateGateway(g PrivateKeyJWTGateway) error {
	u, err := url.Parse(g.Target)
	if err != nil || u == nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" ||
		strings.ContainsAny(g.Target, "\r\n\t ") || !validHost(u.Hostname()) {
		return errors.New("target must be an https URL without credentials, query, fragment or whitespace")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return errors.New("target has an invalid port")
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return errors.New("target has an invalid port")
	}
	if g.CAFile != "" && !absoluteFile(g.CAFile) {
		return errors.New("caFile must be an absolute file path")
	}
	if !absoluteFile(g.BearerTokenFile) {
		return errors.New("bearerTokenFile must be an absolute file path")
	}
	if g.ServerName != "" && !validHost(g.ServerName) {
		return errors.New("serverName is invalid")
	}
	if g.Timeout < 100*time.Millisecond || g.Timeout > 30*time.Second {
		return errors.New("timeout must be between 100ms and 30s")
	}
	return nil
}

func absoluteFile(s string) bool {
	return filepath.IsAbs(s) && filepath.Clean(s) == s && s != string(filepath.Separator) && !strings.ContainsFunc(s, unicode.IsControl)
}

func asciiAlphaNumeric(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
}

func pathRune(r rune) bool {
	return asciiAlphaNumeric(r) || r == '-' || r == '_' || r == '.'
}

func safeSegment(s string) bool {
	return !strings.Contains(s, "/") && safePath(s)
}

// maxWorkspaceRoles bounds the identity map so one document cannot ask the
// driver to hold an unbounded number of Vault sessions.
const maxWorkspaceRoles = 256

// validIdentity accepts a workspace name: nonempty, bounded, no control
// characters and no surrounding whitespace.
func validIdentity(s string) bool {
	return s != "" && len(s) <= 512 && strings.TrimSpace(s) == s && !strings.ContainsFunc(s, unicode.IsControl)
}

func safePath(s string) bool {
	if s == "" {
		return false
	}
	for _, component := range strings.Split(s, "/") {
		if component == "" || component == "." || component == ".." {
			return false
		}
		for _, r := range component {
			if !pathRune(r) {
				return false
			}
		}
	}
	return true
}

// Check node tags before decoding: YAML otherwise coerces floats into integers
// and numbers/bools into strings. Deriving the schema from the structs also
// rejects unknown fields, nulls, aliases and merge keys without a second parse.
func matchesSchema(node *yaml.Node, typ reflect.Type) bool {
	if typ.Kind() == reflect.Slice {
		if node.Kind != yaml.SequenceNode {
			return false
		}
		for _, child := range node.Content {
			if !matchesSchema(child, typ.Elem()) {
				return false
			}
		}
		return true
	}
	if typ.Kind() == reflect.Map {
		if node.Kind != yaml.MappingNode || typ.Key().Kind() != reflect.String {
			return false
		}
		for i := 0; i < len(node.Content); i += 2 {
			key, value := node.Content[i], node.Content[i+1]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || !matchesSchema(value, typ.Elem()) {
				return false
			}
		}
		return true
	}
	if typ.Kind() == reflect.Struct {
		if node.Kind != yaml.MappingNode {
			return false
		}
		// An omitted prefix must not silently grant access to an entire mount.
		hasPrefix := typ != reflect.TypeFor[backend.Prefix]()
		for i := 0; i < len(node.Content); i += 2 {
			key, value := node.Content[i], node.Content[i+1]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" {
				return false
			}
			if key.Value == "prefix" {
				hasPrefix = true
			}
			found := false
			for j := range typ.NumField() {
				field := typ.Field(j)
				if field.Tag.Get("yaml") == key.Value {
					if !matchesSchema(value, field.Type) {
						return false
					}
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
		return hasPrefix
	}
	if node.Kind != yaml.ScalarNode {
		return false
	}
	if typ.Kind() == reflect.String || typ == reflect.TypeOf(time.Duration(0)) {
		return node.Tag == "!!str"
	}
	switch typ.Kind() {
	case reflect.Int:
		return node.Tag == "!!int"
	case reflect.Bool:
		return node.Tag == "!!bool"
	case reflect.Float64:
		return node.Tag == "!!float" || node.Tag == "!!int"
	default:
		return false
	}
}

func hostRune(r rune) bool {
	return asciiAlphaNumeric(r) || r == '-'
}

func validHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !hostRune(r) {
				return false
			}
		}
	}
	return true
}
