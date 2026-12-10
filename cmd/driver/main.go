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
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/mountedfile"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/observe"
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
	var identityCaches []*cache.Resolver
	cacheOptions := cache.Options{TTL: cfg.Cache.TTL, MaxEntries: cfg.Cache.MaxEntries}
	switch cfg.Reader.Backend {
	case "vault":
		logger.Info("vault client configuration", "tls_ca_source", caSource(cfg.Vault.TLS.CAFile),
			"ca_file", cfg.Vault.TLS.CAFile, "timeout", cfg.Vault.Timeout,
			"log_level", cfg.Server.LogLevel)
		client, err := vault.New(cfg.Vault)
		if err != nil {
			logger.Error("vault client initialization failed", "reason", err.Error())
			return err
		}
		client.SetObserver(observer)
		if cfg.Vault.FailFast {
			if err := client.Check(ctx); err != nil {
				return fmt.Errorf("startup Vault authentication failed: %w", err)
			}
		}
		reader = client
		runReader = client.Run
		// Each mapped role is a separate Vault identity with its own token,
		// renewal and retry state. Workspaces sharing a role share one client.
		byRole := map[string]*vault.Client{cfg.Vault.Auth.Role: client}
		for _, role := range cfg.Vault.Auth.Roles {
			if byRole[role] != nil {
				continue
			}
			roleCfg := cfg.Vault
			roleCfg.Auth.Role = role
			identity, err := vault.New(roleCfg)
			if err != nil {
				logger.Error("vault identity initialization failed", "reason", err.Error())
				return err
			}
			identity.SetObserver(observer)
			if cfg.Vault.FailFast {
				if err := identity.Check(ctx); err != nil {
					return fmt.Errorf("startup Vault authentication failed: %w", err)
				}
			}
			byRole[role] = identity
			workers.Go(func() { identity.Run(ctx) })
		}
		for workspace, role := range cfg.Vault.Auth.Roles {
			identityResolver, err := cache.New(byRole[role], cfg.Vault.Namespace, cacheOptions)
			if err != nil {
				return err
			}
			identityResolver.SetObserver(observer)
			workspaceResolvers[workspace] = identityResolver
			identityCaches = append(identityCaches, identityResolver)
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
	if cfg.Reader.Backend == "vault" {
		tenantMgr = tenants.New(store, func(t tenants.Tenant) (backend.Reader, error) {
			roleCfg := cfg.Vault
			roleCfg.Auth.Role = t.Role
			roleCfg.Auth.Token = t.Token
			return vault.New(roleCfg)
		})
		if err := tenantMgr.Start(ctx); err != nil {
			return fmt.Errorf("tenant mappings: %w", err)
		}
		if cfg.Server.AdminAddress != "" {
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
	return server.Serve(ctx, cfg.Server.SocketPath, service, 30*time.Second, logger, func() []slog.Attr {
		s := resolver.Stats()
		for _, identityCache := range identityCaches {
			identity := identityCache.Stats()
			s.Hit += identity.Hit
			s.Miss += identity.Miss
		}
		return []slog.Attr{slog.Uint64("cache_hit", s.Hit), slog.Uint64("cache_miss", s.Miss)}
	}, observer, func() {
		logger.Info("credential driver ready", "reader_backend", cfg.Reader.Backend, "fail_fast", cfg.Vault.FailFast)
		if runReader != nil {
			workers.Go(func() { runReader(ctx) })
		}
	})
}

func caSource(file string) string {
	if file != "" {
		return "system_and_custom"
	}
	return "system"
}
