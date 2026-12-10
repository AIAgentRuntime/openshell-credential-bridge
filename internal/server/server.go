// Package server exposes the credential service over a private Unix socket only.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/credentials/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/observe"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/rpcstate"
	"google.golang.org/grpc"
	"google.golang.org/grpc/status"
)

// Listen refuses symlinks, foreign-owned sockets, and live listeners. The parent
// directory and shared group must be reserved for the gateway and driver.
func Listen(path string) (net.Listener, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("socket path must be absolute")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return nil, errors.New("cannot create socket directory")
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, errors.New("cannot inspect socket directory")
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0007 != 0 {
		return nil, errors.New("socket directory must be private to gateway and driver")
	}
	if info, err = os.Lstat(path); err == nil {
		st, ok := info.Sys().(*syscall.Stat_t)
		if info.Mode()&os.ModeSocket == 0 || !ok || st.Uid != uint32(os.Geteuid()) {
			return nil, errors.New("refusing to replace unsafe socket path")
		}
		conn, dialErr := net.DialTimeout("unix", path, 100*time.Millisecond)
		if dialErr == nil {
			conn.Close()
			return nil, errors.New("credential socket already active")
		}
		if !errors.Is(dialErr, syscall.ECONNREFUSED) && !errors.Is(dialErr, os.ErrNotExist) {
			return nil, errors.New("cannot determine socket liveness")
		}
		if err = os.Remove(path); err != nil {
			return nil, errors.New("cannot remove stale socket")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("cannot inspect socket path")
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, errors.New("cannot listen on credential socket")
	}
	if err = os.Chmod(path, 0660); err != nil {
		listener.Close()
		return nil, errors.New("cannot protect credential socket")
	}
	return listener, nil
}

// Serve installs bounded RPC deadlines and logs only fixed method, status,
// duration, and optional aggregate counters. ready runs after the socket is
// bound and protected, before serving RPCs. Backend errors are never formatted.
func Serve(ctx context.Context, path string, service pb.CredentialDriverServer, timeout time.Duration, logger *slog.Logger, counters func() []slog.Attr, observer *observe.Observer, ready func()) error {
	listener, err := Listen(path)
	if err != nil {
		return err
	}
	defer listener.Close()
	if logger == nil {
		logger = observer.Log()
	}
	rpcServer := grpc.NewServer(grpc.MaxConcurrentStreams(64), grpc.StatsHandler(rpcstate.NewStatsHandler()), grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		start := time.Now()
		response, err := handler(ctx, req)
		elapsed := time.Since(start)
		method := "unknown"
		switch info.FullMethod {
		case pb.CredentialDriver_GetCapabilities_FullMethodName:
			method = "GetCapabilities"
		case pb.CredentialDriver_StoreCredential_FullMethodName:
			method = "StoreCredential"
		case pb.CredentialDriver_DeleteCredential_FullMethodName:
			method = "DeleteCredential"
		case pb.CredentialDriver_ResolveCredentials_FullMethodName:
			method = "ResolveCredentials"
			result := "success"
			if err != nil {
				result = "error"
			}
			observer.Record("resolve", result, elapsed)
		case pb.CredentialDriver_ListCredentials_FullMethodName:
			method = "ListCredentials"
		}
		attrs := []slog.Attr{slog.String("rpc", method), slog.String("code", status.Code(err).String()), slog.Duration("duration", elapsed)}
		if counters != nil {
			attrs = append(attrs, counters()...)
		}
		logger.LogAttrs(ctx, slog.LevelInfo, "credential rpc", attrs...)
		return response, err
	}))
	pb.RegisterCredentialDriverServer(rpcServer, service)
	if ready != nil {
		ready()
	}
	result := make(chan error, 1)
	go func() { result <- rpcServer.Serve(listener) }()
	logger.Info("credential driver listening")
	select {
	case err := <-result:
		if err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			return fmt.Errorf("credential server stopped")
		}
		return nil
	case <-ctx.Done():
	}
	drained := make(chan struct{})
	go func() { rpcServer.GracefulStop(); close(drained) }()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	select {
	case <-drained:
	case <-timer.C:
		rpcServer.Stop()
		<-drained
	}
	if err := <-result; err != nil && !errors.Is(err, grpc.ErrServerStopped) {
		return errors.New("credential server stopped unexpectedly")
	}
	return nil
}
