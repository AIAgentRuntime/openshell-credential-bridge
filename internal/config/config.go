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

	"go.yaml.in/yaml/v3"
)

// Config contains only deployment configuration, never Vault credentials.
type Config struct {
	Broker        Broker              `yaml:"broker"`
	Tenant        Tenant              `yaml:"tenant"`
	Vault         Vault               `yaml:"vault"`
	Server        Server              `yaml:"server"`
	Storage       Storage             `yaml:"storage"`
	ActiveHCV     ActiveHCVConfig     `yaml:"activeHCV"`
	Gateway       GatewayClientConfig `yaml:"gateway"`
	PrivateKeyJWT PrivateKeyJWTConfig `yaml:"privateKeyJWT"`
}

// ActiveHCVConfig opts in to automatic committed-binding discovery.
type ActiveHCVConfig struct {
	Enabled      bool          `yaml:"enabled"`
	PollInterval time.Duration `yaml:"pollInterval"`
}

// GatewayClientConfig describes the one-to-one local Gateway control-plane
// connection. It contains no workspace or provider inventory and never stores
// a bearer token; client mTLS is the only supported authentication mode.
type GatewayClientConfig struct {
	Target         string        `yaml:"target"`
	CAFile         string        `yaml:"caFile"`
	ClientCertFile string        `yaml:"clientCertFile"`
	ClientKeyFile  string        `yaml:"clientKeyFile"`
	ServerName     string        `yaml:"serverName"`
	Timeout        time.Duration `yaml:"timeout"`
}

// PrivateKeyJWTConfig enables Gateway-discovered private_key_jwt refresh.
// Refresh parameters come from dynamic ProviderProfile annotations, not a
// deployment profile whitelist.
type PrivateKeyJWTConfig struct {
	Enabled                  bool          `yaml:"enabled"`
	ProviderPollInterval     time.Duration `yaml:"providerPollInterval"`
	GatewayCredentialDriver  string        `yaml:"gatewayCredentialDriver"`
	GatewayCredentialRuntime bool          `yaml:"gatewayCredentialRuntime"`
}

type Vault struct {
	Address   string        `yaml:"address"`
	Namespace string        `yaml:"namespace"`
	Auth      Auth          `yaml:"auth"`
	TLS       TLS           `yaml:"tls"`
	Timeout   time.Duration `yaml:"timeout"`
	FailFast  bool          `yaml:"failFast"`
	Retry     Retry         `yaml:"retry"`
}

// Retry bounds the shared authentication backoff, including jitter.
type Retry struct {
	InitialInterval time.Duration `yaml:"initialInterval"`
	MaxInterval     time.Duration `yaml:"maxInterval"`
	Multiplier      float64       `yaml:"multiplier"`
	Jitter          float64       `yaml:"jitter"`
}

type Auth struct {
	Method string `yaml:"method"`
	Mount  string `yaml:"mount"`
	// Runtime-only low-level transport fields, never accepted from configuration.
	Role    string `yaml:"-"`
	JWTPath string `yaml:"-"`
}

type TLS struct {
	CAFile string `yaml:"caFile"`
}

type Server struct {
	SocketPath     string `yaml:"socketPath"`
	MetricsAddress string `yaml:"metricsAddress"`
	LogLevel       string `yaml:"logLevel"`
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
			}},
		Server: Server{SocketPath: "/run/openshell/credential-bridge.sock", MetricsAddress: "127.0.0.1:9090", LogLevel: "info"},
		Storage: Storage{
			Backend: "sqlite", SQLite: SQLite{Path: "/data/credentials.db"},
			Encryption: Encryption{KEKFile: "/etc/credentials/kek", KEKID: "v1"},
		},
		Gateway:       GatewayClientConfig{Target: "https://127.0.0.1:8080", Timeout: 5 * time.Second},
		PrivateKeyJWT: PrivateKeyJWTConfig{ProviderPollInterval: defaultPrivateJWTProviderPoll},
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
func (c *Config) Validate() error {
	if err := c.validateBroker(); err != nil {
		return err
	}
	if c.Broker.Enabled || c.Vault.Address != "" {
		if err := c.Vault.Validate(); err != nil {
			return err
		}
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
	if c.ActiveHCV.Enabled {
		if !c.Broker.Enabled {
			return errors.New("activeHCV requires a workspace Vault broker")
		}
		if c.ActiveHCV.PollInterval < time.Second || c.ActiveHCV.PollInterval > 24*time.Hour {
			return errors.New("activeHCV.pollInterval must be between 1s and 24h")
		}
	}
	if !c.PrivateKeyJWT.Enabled && !c.ActiveHCV.Enabled {
		return nil
	}
	if c.PrivateKeyJWT.Enabled && !c.Broker.Enabled {
		return errors.New("privateKeyJWT requires a workspace Vault broker")
	}
	if c.PrivateKeyJWT.Enabled && (c.PrivateKeyJWT.GatewayCredentialDriver != "credential-bridge" || !c.PrivateKeyJWT.GatewayCredentialRuntime) {
		return errors.New("privateKeyJWT.enabled requires gatewayCredentialDriver=credential-bridge and gatewayCredentialRuntime=true")
	}
	if err := c.Gateway.Validate(); err != nil {
		return fmt.Errorf("gateway: %w", err)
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
	if v.TLS.CAFile != "" && !absoluteFile(v.TLS.CAFile) {
		return errors.New("vault.tls.caFile must be an absolute file path")
	}
	return nil
}

const (
	defaultPrivateJWTProviderPoll      = 60 * time.Second
	defaultPrivateKeyJWTGatewayTimeout = 5 * time.Second
)

func (c *PrivateKeyJWTConfig) applyDefaults() {
	if c.ProviderPollInterval == 0 {
		c.ProviderPollInterval = defaultPrivateJWTProviderPoll
	}
}

func (c PrivateKeyJWTConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	if c.ProviderPollInterval < time.Second || c.ProviderPollInterval > 24*time.Hour {
		return errors.New("privateKeyJWT.providerPollInterval must be between 1s and 24h")
	}
	return nil
}

func (g GatewayClientConfig) Validate() error {
	u, err := url.Parse(g.Target)
	if err != nil || u == nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.Path != "" && u.Path != "/" || u.RawPath != "" || u.RawQuery != "" ||
		u.ForceQuery || u.Fragment != "" || strings.ContainsAny(g.Target, "\r\n\t ") ||
		!validHost(u.Hostname()) {
		return errors.New("target must be an https authority URL without credentials, path, query, fragment or whitespace")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return errors.New("target has an invalid port")
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return errors.New("target has an invalid port")
	}
	if !absoluteFile(g.CAFile) {
		return errors.New("caFile must be an absolute file path")
	}
	if !absoluteFile(g.ClientCertFile) || !absoluteFile(g.ClientKeyFile) {
		return errors.New("clientCertFile and clientKeyFile must be absolute file paths")
	}
	if g.ClientCertFile == g.ClientKeyFile || g.ClientCertFile == g.CAFile || g.ClientKeyFile == g.CAFile {
		return errors.New("gateway TLS certificate, key and CA files must be distinct")
	}
	if !validHost(g.ServerName) {
		return errors.New("serverName is required and invalid")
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
		for i := 0; i < len(node.Content); i += 2 {
			key, value := node.Content[i], node.Content[i+1]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" {
				return false
			}
			found := false
			for j := range typ.NumField() {
				field := typ.Field(j)
				if field.Tag.Get("yaml") != "-" && field.Tag.Get("yaml") == key.Value {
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
		return true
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
