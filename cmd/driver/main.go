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

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/active"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/cache"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/crypto"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/driver"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/gateway"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/hcv"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/identity"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/kubejwt"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/mountedfile"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/observe"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/privatejwt"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/server"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage/gormstore"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/tenants"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/tokenregistry"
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
	configResolvers := make(map[string]driver.Resolver)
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
		var issuer *kubejwt.Client
		if cfg.Broker.Enabled {
			issuer, err = kubejwt.New(cfg.Broker.Audience)
			if err != nil {
				return fmt.Errorf("broker Kubernetes client: %w", err)
			}
		}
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
			if issuer != nil {
				binding, ok := cfg.Broker.Bindings[spec.TokenNamespace]
				if !ok || binding.SA != spec.ServiceAccount || binding.Role != spec.Role || spec.JWT != "" {
					return nil, errors.New("unapproved broker identity")
				}
				opts = append(opts, vault.WithJWTSource(func(ctx context.Context) (string, error) {
					return issuer.Token(ctx, spec.TokenNamespace, spec.ServiceAccount)
				}))
			} else if spec.JWT != "" {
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
		if cfg.Broker.Enabled {
			// Broker mode never logs in as the Gateway, even for unknown workspaces.
			reader = denyReader{}
			break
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
			configResolvers[workspace] = roleIdentity.Resolver()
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
	default:
		return errors.New("unsupported credential reader backend")
	}
	var tenantMgr *tenants.Manager
	var authorizeField func(string, backend.Reference) bool
	if cfg.Reader.Backend == "vault" {
		tenantMgr = tenants.New(store, idEnsurer{idMgr}, baseSpec)
		tenantMgr.SetSealer(codec)
		if cfg.Broker.Enabled {
			tenantMgr.EnableBroker(cfg.Broker)
			authorizeField = tenantMgr.Allows
			defer tenantMgr.CloseBroker()
		}
	}
	resolver, err := cache.New(reader, cfg.Vault.Namespace, cacheOptions)
	if err != nil {
		return err
	}
	resolver.SetObserver(observer)
	// Each workspace resolves under its own Vault identity: a role declared in
	// config, or — once onboarded through the tenant API — the tenant's own
	// identity and Vault policy. In broker mode every approved workspace
	// resolves under its registration. The tenant wins, and the lookup happens
	// per call, so onboarding or removing a tenant needs no driver restart.
	workspaceResolver := func(workspace string) driver.Resolver {
		if tenantMgr == nil {
			return configResolvers[workspace]
		}
		if cfg.Broker.Enabled {
			if _, ok := cfg.Broker.Bindings[workspace]; ok {
				return tenants.WorkspaceResolver{Manager: tenantMgr, Workspace: workspace}
			}
			return denyResolver{} // broker mode never falls back to a default identity
		}
		r, onboarded := tenantMgr.ResolverFor(workspace, configResolvers[workspace])
		if r != nil {
			if selected, ok := r.(driver.Resolver); ok {
				return selected
			}
		}
		if onboarded {
			return denyResolver{}
		}
		return nil // non-onboarded workspace uses the driver's default resolver
	}
	var gatewayClient *gateway.Client
	if cfg.PrivateKeyJWT.Enabled || cfg.VaultInject.Enabled || cfg.ActiveHCV.Enabled {
		gatewayClient, err = gateway.Dial(ctx, gateway.Config{
			Target: cfg.Gateway.Target, CAFile: cfg.Gateway.CAFile,
			ClientCertFile: cfg.Gateway.ClientCertFile, ClientKeyFile: cfg.Gateway.ClientKeyFile,
			ServerName: cfg.Gateway.ServerName, Timeout: cfg.Gateway.Timeout,
		})
		if err != nil {
			return fmt.Errorf("gateway client setup failed: %w", err)
		}
		defer func() { _ = gatewayClient.Close() }()
	}
	if tenantMgr != nil {
		if cfg.VaultInject.Enabled {
			tenantMgr.SetInjector(func(ctx context.Context, req tenants.InjectRequest) error {
				ref, err := hcv.ParseReference(req.Reference)
				if err != nil {
					logger.Warn("vault inject reference invalid", "workspace", req.Workspace, "provider", req.Provider, "credential", req.Credential)
					return err
				}
				if selected := workspaceResolver(req.Workspace); selected != nil {
					selected.Forget(ref)
				} else {
					resolver.Forget(ref)
				}
				if err := gatewayClient.PushCredentialReference(ctx, req.Workspace, req.Provider, req.Credential, req.Reference); err != nil {
					logger.Warn("vault inject update failed", "workspace", req.Workspace, "provider", req.Provider, "credential", req.Credential, "reason", err.Error())
					return err
				}
				logger.Info("vault inject provider updated", "workspace", req.Workspace, "provider", req.Provider, "credential", req.Credential)
				return nil
			})
		}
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
	if tenantMgr != nil && !cfg.Broker.Enabled {
		workspacePrefixes = tenantMgr.WorkspacePrefixes
	}
	memoryTokens := tokenregistry.New()
	policyOnlyBroker := cfg.Broker.Enabled && cfg.Broker.PolicyOnly && cfg.Reader.Backend == "vault"
	service := driver.New(resolver, store, codec, driver.Options{
		PolicyOnlyBroker:  policyOnlyBroker,
		Logger:            logger,
		AllowedPrefixes:   cfg.Vault.AllowedPrefixes,
		AllowManaged:      cfg.Storage.AllowManaged,
		Resolvers:         workspaceResolver,
		WorkspacePrefixes: workspacePrefixes,
		AuthorizeField:    authorizeField,
		MemoryTokens:      memoryTokens,
	})

	var activeController *active.Controller
	if cfg.ActiveHCV.Enabled {
		workspaces := make([]string, 0, len(cfg.Broker.Bindings))
		for workspace := range cfg.Broker.Bindings {
			workspaces = append(workspaces, workspace)
		}
		activeController = &active.Controller{PolicyOnlyBroker: policyOnlyBroker, Gateway: gatewayClient, Driver: service, Workspaces: workspaces,
			AllowedPrefixes: cfg.Vault.AllowedPrefixes, Interval: cfg.ActiveHCV.PollInterval, Logger: logger}
	}
	var privateController *privatejwt.Controller
	if cfg.PrivateKeyJWT.Enabled {
		fileReferences := make(map[backend.Reference]struct{}, len(cfg.Reader.Files.Mappings))
		for _, mapping := range cfg.Reader.Files.Mappings {
			fileReferences[backend.Reference{Mount: mapping.Mount, Path: mapping.Path, Key: mapping.Key}] = struct{}{}
		}
		privateController, err = privatejwt.NewControllerWithGateway(gatewayClient, cfg.PrivateKeyJWT.ProviderPollInterval,
			privateJWTReader{defaultResolver: resolver, resolvers: workspaceResolver,
				allowedPrefixes: cfg.Vault.AllowedPrefixes, workspacePrefixes: workspacePrefixes,
				fileReferences: fileReferences, broker: cfg.Broker.Enabled, policyOnlyBroker: policyOnlyBroker, authorizeField: authorizeField}, cfg.Reader.Backend, logger, observer, memoryTokens)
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
		if activeController != nil {
			workers.Go(func() { activeController.Run(ctx) })
		}
		if privateController != nil {
			workers.Go(func() { privateController.Run(ctx) })
		}
	})
}

type privateJWTReader struct {
	policyOnlyBroker  bool
	broker            bool
	authorizeField    func(string, backend.Reference) bool
	defaultResolver   driver.Resolver
	resolvers         func(string) driver.Resolver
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
	} else if r.broker && r.policyOnlyBroker && sourceMode == "vault" {
		ref, err = hcv.ParseReference(locator)
	} else {
		ref, err = driver.AuthorizeReference(locator, workspace, r.allowedPrefixes, r.workspacePrefixes)
	}
	if err != nil {
		return "", err
	}
	if r.broker && (sourceMode != "vault" || workspace == "" || r.authorizeField == nil || !r.authorizeField(workspace, ref)) {
		return "", backend.ErrForbidden
	}
	resolver := r.defaultResolver
	if r.resolvers != nil {
		if selected := r.resolvers(workspace); selected != nil {
			resolver = selected
		} else if r.broker {
			return "", backend.ErrForbidden
		}
	} else if r.broker {
		return "", backend.ErrForbidden
	}
	if resolver == nil {
		return "", errors.New("workspace Vault resolver is unavailable")
	}
	resolver.Forget(ref)
	values, err := resolver.Resolve(cache.FreshContext(ctx), []backend.Reference{ref})
	if err != nil {
		return "", err
	}
	if len(values) != 1 || values[0] == "" {
		return "", errors.New("private_key_jwt source reference returned no value")
	}
	return values[0], nil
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

type denyReader struct{}

func (denyReader) Read(context.Context, string, string) (map[string]any, error) {
	return nil, backend.ErrForbidden
}

// denyResolver fails closed for an onboarded workspace whose tenant identity is
// unavailable, so it never inherits a config-declared or default Vault role.
type denyResolver struct{}

func (denyResolver) Resolve(context.Context, []backend.Reference) ([]string, error) {
	return nil, fmt.Errorf("%w: tenant identity unavailable", backend.ErrForbidden)
}

func (denyResolver) Forget(backend.Reference) {}
