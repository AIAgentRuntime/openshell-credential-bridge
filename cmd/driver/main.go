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
	ctx, stop := terminationContext()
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
	if err := cfg.Validate(); err != nil {
		return err
	}
	store, codec, err := openStorage(parent, cfg.Storage, false)
	if err != nil {
		return err
	}
	defer func() {
		if err := store.Close(); err != nil {
			logger.Error("credential storage close failed")
		}
	}()
	var gatewayClient *gateway.Client
	var cancelProducers context.CancelFunc
	ready := make(chan struct{})
	ctx, cancel := runtimeContext(parent, func(drainCtx context.Context) {
		select {
		case <-ready:
			if cfg.PrivateKeyJWT.Enabled && gatewayClient != nil {
				result := gatewayClient.DrainUpdates(drainCtx, cancelProducers)
				logger.Info("planned shutdown delivery drain", "outcome", result.Reason, "in_flight", result.InFlight, "supervisor_applied", false, "handoff", "best_effort")
			}
		default: // Startup has not begun publishing; do not delay cancellation.
		}
	})
	producerCtx, cancelProducers := context.WithCancel(ctx)
	defer cancelProducers()
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
		logger.Info("credential driver stopped")
	}()
	logger.Info("credential driver starting", "broker_enabled", cfg.Broker.Enabled)
	observer := observe.New(logger)
	var idMgr *identity.Manager
	var tenantMgr *tenants.Manager
	if cfg.Broker.Enabled {
		issuer, err := kubejwt.New(cfg.Broker.Audience)
		if err != nil {
			return fmt.Errorf("broker Kubernetes client: %w", err)
		}
		idMgr = identity.NewManager(func(spec identity.Spec) (*vault.Client, error) {
			binding, ok := cfg.Broker.Bindings[spec.TokenNamespace]
			if !ok || binding.SA != spec.ServiceAccount || binding.Role != spec.Role || spec.JWT != "" {
				return nil, errors.New("unapproved broker identity")
			}
			vc := cfg.Vault
			vc.Auth.Role = spec.Role
			vc.Auth.JWTPath = "" // Broker login is TokenRequest-only; never a mounted file.
			return vault.New(vc, vault.WithJWTSource(func(ctx context.Context) (string, error) {
				return issuer.Token(ctx, spec.TokenNamespace, spec.ServiceAccount)
			}))
		}, cache.Options{})
		idMgr.SetObserver(observer)
		base := identity.Spec{Address: cfg.Vault.Address, Namespace: cfg.Vault.Namespace, CAFile: cfg.Vault.TLS.CAFile, Mount: cfg.Vault.Auth.Mount, Timeout: cfg.Vault.Timeout, Retry: cfg.Vault.Retry}
		tenantMgr = tenants.New(idEnsurer{idMgr}, base, cfg.Broker)
		if err := tenantMgr.Start(ctx); err != nil {
			return err
		}
		defer tenantMgr.CloseBroker()
		if cfg.Vault.FailFast {
			for _, spec := range idMgr.List() {
				if id, ok := idMgr.Get(spec.ID); ok {
					if err := id.Check(ctx); err != nil {
						return fmt.Errorf("workspace Vault authentication failed: %w", err)
					}
				}
			}
		}
	}
	workspaceResolver := func(workspace string) driver.Resolver {
		if tenantMgr == nil {
			return nil
		}
		r := tenantMgr.Resolver(workspace)
		if r == nil {
			return nil
		}
		return r
	}
	if cfg.PrivateKeyJWT.Enabled || cfg.Broker.CheckInterval > 0 {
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
	memoryTokens := tokenregistry.New()
	var hcvController *active.Controller
	if cfg.Broker.CheckInterval > 0 {
		workspaces := make([]string, 0, len(cfg.Tenant.Workspaces))
		for _, workspace := range cfg.Tenant.Workspaces {
			workspaces = append(workspaces, workspace.Workspace)
		}
		hcvController = &active.Controller{Gateway: gatewayClient, Workspaces: workspaces, Interval: cfg.Broker.CheckInterval, Logger: logger}
	}
	var hcvObserver driver.HCVObserver
	if hcvController != nil {
		hcvObserver = hcvController
	}
	service := driver.New(store, codec, driver.Options{HCVObserver: hcvObserver, Logger: logger, AllowManaged: cfg.Storage.AllowManaged, BrokerResolvers: workspaceResolver, MemoryTokens: memoryTokens})

	if hcvController != nil {
		hcvController.Driver = service
	}
	var privateController *privatejwt.Controller
	if cfg.PrivateKeyJWT.Enabled {
		privateController, err = privatejwt.NewControllerWithGateway(gatewayClient,
			privateJWTReader{resolvers: workspaceResolver}, "vault", logger, observer, memoryTokens)
		if err != nil {
			return fmt.Errorf("private_key_jwt controller setup failed: %w", err)
		}
		logger.Info("private_key_jwt Gateway prerequisites verified", "gateway_credential_driver", cfg.PrivateKeyJWT.GatewayCredentialDriver, "gateway_credential_runtime", cfg.PrivateKeyJWT.GatewayCredentialRuntime, "allow_managed", cfg.Storage.AllowManaged)
	}
	return server.Serve(ctx, cfg.Server.SocketPath, service, 30*time.Second, logger, func() []slog.Attr {
		s := cache.Stats{}
		if tenantMgr != nil {
			s = tenantMgr.Stats()
		}
		return []slog.Attr{slog.Uint64("cache_hit", s.Hit), slog.Uint64("cache_miss", s.Miss)}
	}, observer, func() {
		logger.Info("credential driver ready", "broker_enabled", cfg.Broker.Enabled)
		close(ready)
		if hcvController != nil {
			workers.Go(func() { hcvController.Run(producerCtx) })
		}
		if privateController != nil {
			workers.Go(func() { privateController.Run(producerCtx) })
		}
	})
}

type privateJWTReader struct{ resolvers func(string) driver.Resolver }

func (r privateJWTReader) Read(ctx context.Context, workspace, sourceMode, locator string) (string, error) {
	if workspace == "" || sourceMode != "vault" || r.resolvers == nil {
		return "", backend.ErrForbidden
	}
	plain, transform, err := hcv.SplitPrivateKey(locator)
	if err != nil {
		return "", err
	}
	ref, err := hcv.ParseReference(plain)
	if err != nil {
		return "", err
	}
	resolver := r.resolvers(workspace)
	if resolver == nil {
		return "", backend.ErrForbidden
	}
	resolver.Forget(ref)
	values, err := resolver.Resolve(cache.FreshContext(ctx), []backend.Reference{ref})
	if err != nil {
		return "", err
	}
	if len(values) != 1 || values[0] == "" {
		return "", errors.New("private_key_jwt source reference returned no value")
	}
	return transform.Apply(values[0])
}

// idEnsurer adapts the identity manager to the tenants package's interface
// (its Ensure returns the concrete *identity.Identity).
type idEnsurer struct{ m *identity.Manager }

func (e idEnsurer) Ensure(ctx context.Context, spec identity.Spec) (tenants.Identity, error) {
	return e.m.Ensure(ctx, spec)
}

func (e idEnsurer) Revoke(id string) error { return e.m.Revoke(id) }
