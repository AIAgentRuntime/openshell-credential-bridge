package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/fourhu/openshell-credential-bridge/internal/cache"
	"github.com/fourhu/openshell-credential-bridge/internal/config"
	"github.com/fourhu/openshell-credential-bridge/internal/crypto"
	"github.com/fourhu/openshell-credential-bridge/internal/driver"
	"github.com/fourhu/openshell-credential-bridge/internal/observe"
	"github.com/fourhu/openshell-credential-bridge/internal/server"
	"github.com/fourhu/openshell-credential-bridge/internal/storage/gormstore"
	"github.com/fourhu/openshell-credential-bridge/internal/vault"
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
	store, err := gormstore.Open(ctx, cfg.SQLite.Path, codec.Tag("storage-key-check", cfg.Encryption.KEKID), initialize)
	return store, codec, err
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
	logger.Info("credential driver starting", "fail_fast", cfg.Vault.FailFast)
	logger.Info("vault client configuration", "tls_ca_source", caSource(cfg.Vault.TLS.CAFile),
		"ca_file", cfg.Vault.TLS.CAFile, "timeout", cfg.Vault.Timeout,
		"log_level", cfg.Server.LogLevel)
	observer := observe.New(logger)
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
	resolver, err := cache.New(client, cfg.Vault.Namespace, cache.Options{TTL: cfg.Cache.TTL, MaxEntries: cfg.Cache.MaxEntries})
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
	service := driver.New(resolver, store, codec, driver.Options{AllowedPrefixes: cfg.Vault.AllowedPrefixes, AllowManaged: cfg.Storage.AllowManaged})
	return server.Serve(ctx, cfg.Server.SocketPath, service, 30*time.Second, logger, func() []slog.Attr {
		s := resolver.Stats()
		return []slog.Attr{slog.Uint64("cache_hit", s.Hit), slog.Uint64("cache_miss", s.Miss)}
	}, observer, func() {
		logger.Info("credential driver ready", "fail_fast", cfg.Vault.FailFast)
		workers.Go(func() { client.Run(ctx) })
	})
}

func caSource(file string) string {
	if file != "" {
		return "system_and_custom"
	}
	return "system"
}
