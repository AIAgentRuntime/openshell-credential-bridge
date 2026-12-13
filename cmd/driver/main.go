package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/cache"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/crypto"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/driver"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/gateway"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/hcv"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/identity"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/mountedfile"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/observe"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/privatejwt"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/server"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage/gormstore"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/tenants"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/vault"
)

func main() {
	var level slog.LevelVar
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: &level}))
	if err := run(logger, &level); err != nil {
		logger.Error("credential driver failed", "reason", err.Error())
		os.Exit(1)
	}
}

func run(logger *slog.Logger, level *slog.LevelVar) error {
	configPath := flag.String("config", "/etc/openshell/credential-bridge.yaml", "bridge YAML configuration")
	socket := flag.String("bind-socket", "", "override configured Unix socket (gateway-managed launch)")
	version := flag.Bool("version", false, "print driver version")
	probe := flag.String("probe-socket", "", "negotiate with a running driver (no Vault access)")
	initStorage := flag.Bool("init-storage", false, "initialize or verify the configured SQLite store and exit")
	logLevel := flag.String("log-level", "", "override server.logLevel (debug, info, warn, error)")
	flag.Parse()
	if *version {
		fmt.Println(driver.Version)
		return nil
	}
	if flag.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments")
	}
	if *probe != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return server.Probe(ctx, *probe)
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	if *logLevel != "" {
		cfg.Server.LogLevel = *logLevel
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	var configuredLevel slog.Level
	if err := configuredLevel.UnmarshalText([]byte(cfg.Server.LogLevel)); err != nil {
		return errors.New("invalid log level")
	}
	level.Set(configuredLevel)
	logger.Debug("configuration loaded", "log_level", cfg.Server.LogLevel)
	if *socket != "" {
		cfg.Server.SocketPath = *socket
		if err := cfg.Validate(); err != nil {
			return err
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if *initStorage {
		store, _, err := openStorage(ctx, cfg.Storage, true)
		if err != nil {
			return err
		}
		logger.Info("credential storage initialized")
		return store.Close()
	}
	return serve(ctx, cfg, logger)
}

func openStorage(ctx context.Context, cfg config.Storage, initialize bool) (*gormstore.Store, *crypto.Codec, error) {
	codec, err := crypto.Load(cfg.Encryption.KEKFile, cfg.Encryption.KEKID)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	verifier := codec.Tag("storage-key-check", cfg.Encryption.KEKID)
	var store *gormstore.Store
	switch cfg.Backend {
	case "sqlite":
		store, err = gormstore.Open(ctx, cfg.SQLite.Path, verifier, initialize)
	case "postgres":
		var dsn string
		dsn, err = readSecretString(cfg.Postgres.DSNFile)
		if err == nil {
			store, err = gormstore.OpenPostgres(ctx, dsn, verifier, initialize)
		}
	case "memory":
		store, err = gormstore.OpenMemory(ctx, verifier, initialize)
	default:
		err = errors.New("unsupported storage backend")
	}
	return store, codec, err
}

func readSecretString(path string) (string, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", errors.New("cannot open storage secret file")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 16*1024 {
		return "", errors.New("invalid storage secret file")
	}
	data, err := io.ReadAll(io.LimitReader(file, 16*1024+1))
	if err != nil || len(data) == 0 || len(data) > 16*1024 {
		return "", errors.New("invalid storage secret file")
	}
	value := string(data)
	if strings.TrimSpace(value) != value || strings.ContainsRune(value, '\x00') {
		return "", errors.New("invalid storage secret file")
	}
	return value, nil
}

func serve(parent context.Context, cfg config.Config, logger *slog.Logger) error {
	store, codec, err := openStorage(parent, cfg.Storage, false)
	if err != nil {
		return err
	}
	defer func() {
		if err := store.Close(); err != nil {
			logger.Error("credential storage close failed")
		}
	}()
	ctx, cancel := context.WithCancel(parent)
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
		logger.Info("credential driver stopped")
	}()
	logger.Info("credential driver starting", "reader_backend", cfg.Reader.Backend, "fail_fast", cfg.Vault.FailFast)
	observer := observe.New(logger)
	var reader backend.Reader
	var runReader func(context.Context)
	workspaceResolvers := make(map[string]driver.Resolver)
	workspaceIdentities := make(map[string]*identity.Identity)
	var idMgr *identity.Manager
	var defaultIdentity *identity.Identity
	var baseSpec identity.Spec
	cacheOptions := cache.Options{TTL: cfg.Cache.TTL, MaxEntries: cfg.Cache.MaxEntries}
	switch cfg.Reader.Backend {
	case "vault":
		logger.Info("vault client configuration", "tls_ca_source", caSource(cfg.Vault.TLS.CAFile),
			"ca_file", cfg.Vault.TLS.CAFile, "timeout", cfg.Vault.Timeout,
			"log_level", cfg.Server.LogLevel)
		// The Identity Manager owns every Vault session: config-declared roles
		// and API-onboarded tenant identities are the same kind of object.
		idMgr = identity.NewManager(func(spec identity.Spec) (*vault.Client, error) {
			vc := cfg.Vault
			vc.Address = spec.Address
			vc.Namespace = spec.Namespace
			vc.TLS.CAFile = spec.CAFile
			vc.Auth.Mount = spec.Mount
			vc.Auth.Role = spec.Role
			vc.Timeout = spec.Timeout
			vc.Retry = spec.Retry
			var opts []vault.Option
			if spec.JWT != "" {
				opts = append(opts, vault.WithServiceAccountJWT(spec.JWT))
			}
			return vault.New(vc, opts...)
		}, cacheOptions)
		idMgr.SetObserver(observer)
		baseSpec = identity.Spec{
			Address: cfg.Vault.Address, Namespace: cfg.Vault.Namespace,
			CAFile: cfg.Vault.TLS.CAFile, Mount: cfg.Vault.Auth.Mount,
			Timeout: cfg.Vault.Timeout, Retry: cfg.Vault.Retry,
		}
		defaultIdentity, err = idMgr.Ensure(ctx, withRole(baseSpec, "default", cfg.Vault.Auth.Role))
		if err != nil {
			logger.Error("vault identity initialization failed", "reason", err.Error())
			return err
		}
		if cfg.Vault.FailFast {
			if err := defaultIdentity.Check(ctx); err != nil {
				return fmt.Errorf("startup Vault authentication failed: %w", err)
			}
		}
		reader = defaultIdentity
		// Each mapped role is a separate identity with its own token, renewal
		// and retry state. Workspaces sharing a role share one session.
		for _, role := range cfg.Vault.Auth.Roles {
			roleIdentity, err := idMgr.Ensure(ctx, withRole(baseSpec, "role:"+role, role))
			if err != nil {
				logger.Error("vault identity initialization failed", "reason", err.Error())
				return err
			}
			if cfg.Vault.FailFast {
				if err := roleIdentity.Check(ctx); err != nil {
					return fmt.Errorf("startup Vault authentication failed: %w", err)
				}
			}
		}
		for workspace, role := range cfg.Vault.Auth.Roles {
			roleIdentity, ok := idMgr.Get("role:" + role)
			if !ok {
				return fmt.Errorf("workspace %s references unknown role %s", workspace, role)
			}
			workspaceResolvers[workspace] = roleIdentity.Resolver()
			workspaceIdentities[workspace] = roleIdentity
			logger.Info("workspace vault identity configured", "workspace", workspace, "role", role)
		}
	case "files":
		files, err := mountedfile.New(cfg.Reader.Files)
		if err != nil {
			return err
		}
		defer func() {
			if err := files.Close(); err != nil {
				logger.Error("mounted-file reader close failed")
			}
		}()
		reader = files
		cacheOptions = cache.Options{FileBudget: cache.NewFileResolveBudget()}
		if len(cfg.PrivateKeyJWT.Profiles) != 0 {
			idMgr, defaultIdentity, baseSpec, err = ensureVaultOutputIdentity(ctx, cfg, observer)
			if err != nil {
				return err
			}
		}
	default:
		return errors.New("unsupported credential reader backend")
	}
	var tenantMgr *tenants.Manager
	if cfg.Reader.Backend == "vault" {
		tenantMgr = tenants.New(store, idEnsurer{idMgr}, baseSpec)
		tenantMgr.SetSealer(codec)
		if err := tenantMgr.Start(ctx); err != nil {
			return fmt.Errorf("tenant mappings: %w", err)
		}
		if cfg.Server.AdminAddress != "" {
			adminToken, err := os.ReadFile(cfg.Server.AdminTokenFile)
			if err != nil {
				return fmt.Errorf("admin token file: %w", err)
			}
			if strings.TrimSpace(string(adminToken)) == "" {
				return errors.New("admin token file is empty")
			}
			tenantMgr.SetAuthToken(strings.TrimSpace(string(adminToken)))
			listener, err := net.Listen("tcp", cfg.Server.AdminAddress)
			if err != nil {
				return errors.New("cannot listen on admin address")
			}
			admin := &http.Server{Handler: tenantMgr.Handler(), ReadHeaderTimeout: 2 * time.Second, WriteTimeout: 5 * time.Second}
			workers.Go(func() {
				if err := admin.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
					logger.Error("admin listener failed")
					cancel()
				}
			})
			defer func() {
				shutdown, stop := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
				defer stop()
				if err := admin.Shutdown(shutdown); err != nil {
					_ = admin.Close()
				}
			}()
			logger.Info("tenant management API listening", "address", cfg.Server.AdminAddress)
		}
	}
	resolver, err := cache.New(reader, cfg.Vault.Namespace, cacheOptions)
	if err != nil {
		return err
	}
	resolver.SetObserver(observer)
	if cfg.Server.MetricsAddress != "" {
		listener, err := net.Listen("tcp", cfg.Server.MetricsAddress)
		if err != nil {
			return errors.New("cannot listen on metrics address")
		}
		mux := http.NewServeMux()
		mux.Handle("/metrics", observer)
		metrics := &http.Server{Handler: mux, ReadHeaderTimeout: 2 * time.Second, WriteTimeout: 5 * time.Second}
		workers.Go(func() {
			if err := metrics.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("metrics listener failed")
				cancel()
			}
		})
		defer func() {
			shutdown, stop := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			defer stop()
			if err := metrics.Shutdown(shutdown); err != nil {
				_ = metrics.Close()
			}
		}()
	}
	var workspacePrefixes func(string) ([]backend.Prefix, bool)
	if tenantMgr != nil {
		workspacePrefixes = tenantMgr.WorkspacePrefixes
	}
	service := driver.New(resolver, store, codec, driver.Options{
		AllowedPrefixes:   cfg.Vault.AllowedPrefixes,
		AllowManaged:      cfg.Storage.AllowManaged,
		Resolvers:         workspaceResolvers,
		WorkspacePrefixes: workspacePrefixes,
	})

	var privateController *privatejwt.Controller
	var gatewayClients []*gateway.Client
	if len(cfg.PrivateKeyJWT.Profiles) != 0 {
		registrations := make([]privatejwt.Registration, 0, len(cfg.PrivateKeyJWT.Profiles))
		for _, registration := range cfg.PrivateKeyJWT.Profiles {
			registrations = append(registrations, privatejwt.Registration{
				ProfileID: registration.ProfileID, ID: registration.RegistrationID,
				SourceMode: registration.Source, PrivateKeyRef: registration.PrivateKeyRef,
				TokenEndpoint: registration.TokenEndpoint, ClientID: registration.ClientID,
				Audience: registration.Audience, Scope: strings.Join(registration.Scopes, " "),
				CredentialKey: registration.CredentialKey, AccessTokenRef: registration.AccessTokenRef,
				AssertionTTL: registration.AssertionTTL, RefreshBefore: registration.RefreshBefore,
				SourcePollInterval: registration.SourcePollInterval, TokenTimeout: registration.TokenTimeout,
			})
		}
		privateWorkspaces := make([]privatejwt.Workspace, 0, len(cfg.PrivateKeyJWT.Workspaces))
		for _, workspace := range cfg.PrivateKeyJWT.Workspaces {
			client, err := gateway.Dial(ctx, gateway.Config{
				Target: workspace.Gateway.Target, CAFile: workspace.Gateway.CAFile,
				ServerName: workspace.Gateway.ServerName, BearerTokenFile: workspace.Gateway.BearerTokenFile,
				Timeout: workspace.Gateway.Timeout,
			}, workspace.Name)
			if err != nil {
				return fmt.Errorf("private_key_jwt Gateway setup for workspace %s failed: %w", workspace.Name, err)
			}
			gatewayClients = append(gatewayClients, client)
			privateWorkspaces = append(privateWorkspaces, privatejwt.Workspace{
				Name: workspace.Name, PollInterval: workspace.PollInterval, Gateway: client,
			})
		}
		defer func() {
			for _, client := range gatewayClients {
				_ = client.Close()
			}
		}()
		fileReferences := make(map[backend.Reference]struct{}, len(cfg.Reader.Files.Mappings))
		for _, mapping := range cfg.Reader.Files.Mappings {
			fileReferences[backend.Reference{Mount: mapping.Mount, Path: mapping.Path, Key: mapping.Key}] = struct{}{}
		}
		privateController, err = privatejwt.NewController(registrations, privateWorkspaces,
			privateJWTReader{defaultResolver: resolver, resolvers: workspaceResolvers,
				allowedPrefixes: cfg.Vault.AllowedPrefixes, workspacePrefixes: workspacePrefixes,
				fileReferences: fileReferences},
			privateJWTWriter{defaultIdentity: defaultIdentity, identities: workspaceIdentities,
				writePrefixes: cfg.Vault.WriteAllowedPrefixes, workspacePrefixes: workspacePrefixes}, logger, observer)
		if err != nil {
			return fmt.Errorf("private_key_jwt controller setup failed: %w", err)
		}
		logger.Info("private_key_jwt Gateway prerequisites verified", "gateway_credential_driver", cfg.PrivateKeyJWT.GatewayCredentialDriver, "gateway_credential_runtime", cfg.PrivateKeyJWT.GatewayCredentialRuntime, "allow_managed", cfg.Storage.AllowManaged)
	}
	return server.Serve(ctx, cfg.Server.SocketPath, service, 30*time.Second, logger, func() []slog.Attr {
		s := resolver.Stats()
		if idMgr != nil {
			all := idMgr.Stats()
			s.Hit += all.Hit
			s.Miss += all.Miss
		}
		return []slog.Attr{slog.Uint64("cache_hit", s.Hit), slog.Uint64("cache_miss", s.Miss)}
	}, observer, func() {
		logger.Info("credential driver ready", "reader_backend", cfg.Reader.Backend, "fail_fast", cfg.Vault.FailFast)
		if runReader != nil {
			workers.Go(func() { runReader(ctx) })
		}
		if privateController != nil {
			workers.Go(func() { privateController.Run(ctx) })
		}
	})
}

type privateJWTReader struct {
	defaultResolver   driver.Resolver
	resolvers         map[string]driver.Resolver
	allowedPrefixes   []backend.Prefix
	workspacePrefixes func(string) ([]backend.Prefix, bool)
	fileReferences    map[backend.Reference]struct{}
}

func (r privateJWTReader) Read(ctx context.Context, workspace, sourceMode, locator string) (string, error) {
	var (
		ref backend.Reference
		err error
	)
	if sourceMode == "files" {
		ref, err = hcv.ParseReference(locator)
		if err == nil {
			if _, ok := r.fileReferences[ref]; !ok {
				return "", errors.New("private_key_jwt file reference is not mapped")
			}
		}
	} else {
		ref, err = driver.AuthorizeReference(locator, workspace, r.allowedPrefixes, r.workspacePrefixes)
	}
	if err != nil {
		return "", err
	}
	resolver := r.defaultResolver
	if selected := r.resolvers[workspace]; selected != nil {
		resolver = selected
	}
	if resolver == nil {
		return "", errors.New("workspace Vault resolver is unavailable")
	}
	resolver.Forget(ref)
	values, err := resolver.Resolve(ctx, []backend.Reference{ref})
	if err != nil {
		return "", err
	}
	if len(values) != 1 || values[0] == "" {
		return "", errors.New("private_key_jwt source reference returned no value")
	}
	return values[0], nil
}

type privateJWTWriter struct {
	defaultIdentity   *identity.Identity
	identities        map[string]*identity.Identity
	writePrefixes     []backend.Prefix
	workspacePrefixes func(string) ([]backend.Prefix, bool)
}

func (w privateJWTWriter) Write(ctx context.Context, workspace, locator, value string) error {
	ref, err := driver.AuthorizeReference(locator, workspace, w.writePrefixes, w.workspacePrefixes)
	if err != nil {
		return err
	}
	selected := w.defaultIdentity
	if identity := w.identities[workspace]; identity != nil {
		selected = identity
	}
	if selected == nil {
		return errors.New("workspace Vault identity is unavailable")
	}
	return selected.WriteField(ctx, ref.Mount, ref.Path, ref.Key, value)
}

func ensureVaultOutputIdentity(ctx context.Context, cfg config.Config, observer *observe.Observer) (*identity.Manager, *identity.Identity, identity.Spec, error) {
	manager := identity.NewManager(func(spec identity.Spec) (*vault.Client, error) {
		vc := cfg.Vault
		vc.Address = spec.Address
		vc.Namespace = spec.Namespace
		vc.TLS.CAFile = spec.CAFile
		vc.Auth.Mount = spec.Mount
		vc.Auth.Role = spec.Role
		vc.Timeout = spec.Timeout
		vc.Retry = spec.Retry
		var opts []vault.Option
		if spec.JWT != "" {
			opts = append(opts, vault.WithServiceAccountJWT(spec.JWT))
		}
		return vault.New(vc, opts...)
	}, cache.Options{TTL: 0})
	manager.SetObserver(observer)
	spec := identity.Spec{Address: cfg.Vault.Address, Namespace: cfg.Vault.Namespace, CAFile: cfg.Vault.TLS.CAFile, Mount: cfg.Vault.Auth.Mount, Timeout: cfg.Vault.Timeout, Retry: cfg.Vault.Retry}
	selected, err := manager.Ensure(ctx, withRole(spec, "privatejwt-output", cfg.Vault.Auth.Role))
	if err != nil {
		return nil, nil, spec, fmt.Errorf("private_key_jwt Vault output identity: %w", err)
	}
	if cfg.Vault.FailFast {
		if err := selected.Check(ctx); err != nil {
			return nil, nil, spec, fmt.Errorf("private_key_jwt Vault output authentication failed: %w", err)
		}
	}
	return manager, selected, spec, nil
}

// idEnsurer adapts the identity manager to the tenants package's interface
// (its Ensure returns the concrete *identity.Identity).
type idEnsurer struct{ m *identity.Manager }

func (e idEnsurer) Ensure(ctx context.Context, spec identity.Spec) (tenants.Identity, error) {
	return e.m.Ensure(ctx, spec)
}

func (e idEnsurer) Revoke(id string) error { return e.m.Revoke(id) }

// withRole clones a base spec under a stable ID with one Vault role.
func withRole(base identity.Spec, id, role string) identity.Spec {
	s := base
	s.ID = id
	s.Role = role
	return s
}

func caSource(file string) string {
	if file != "" {
		return "system_and_custom"
	}
	return "system"
}
