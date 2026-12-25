package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/cache"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/observe"
)

func diagnosticLogs(t *testing.T, logs *bytes.Buffer) []map[string]any {
	t.Helper()
	var records []map[string]any
	decoder := json.NewDecoder(strings.NewReader(logs.String()))
	for decoder.More() {
		var record map[string]any
		if err := decoder.Decode(&record); err != nil {
			t.Fatal(err)
		}
		records = append(records, record)
	}
	for _, secret := range []string{"diagnostic-token-canary", "diagnostic-body-canary", "projected-jwt-one", "private-mount", "private-path", "fixture-value", "unrequested-value", "tenant-role", "diagnostic-header-canary"} {
		if strings.Contains(logs.String(), secret) {
			t.Fatalf("diagnostic log leaked %s", secret)
		}
	}
	return records
}

func TestReadDiagnosticsStatusAndLevels(t *testing.T) {
	for _, tc := range []struct {
		name   string
		level  slog.Level
		status int
	}{
		{"info success", slog.LevelInfo, 200},
		{"debug success", slog.LevelDebug, 200},
		{"info forbidden", slog.LevelInfo, 403},
		{"debug forbidden", slog.LevelDebug, 403},
		{"not found", slog.LevelInfo, 404},
		{"rate limit", slog.LevelInfo, 429},
		{"internal error", slog.LevelInfo, 500},
		{"unavailable", slog.LevelInfo, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Private", "diagnostic-header-canary")
				switch {
				case strings.HasSuffix(r.URL.Path, "/login"):
					authJSON(t, w, "diagnostic-token-canary", 3600, true)
				case r.URL.Path == "/v1/auth/token/lookup-self":
					writeJSON(t, w, 200, map[string]any{"data": map[string]any{"ttl": 3600}})
				default:
					if tc.status == 200 {
						dataJSON(t, w)
					} else {
						writeJSON(t, w, tc.status, map[string]any{"errors": []string{"diagnostic-body-canary"}})
					}
				}
			}))
			defer s.Close()
			c := newClient(t, testConfig(t, s.URL))
			var logs bytes.Buffer
			c.SetObserver(observe.New(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: tc.level}))))
			_, err := c.Read(t.Context(), "private-mount", "private-path")
			if (err == nil) != (tc.status == 200) {
				t.Fatalf("unexpected read result: %v", err)
			}
			readRecords, requestRecords := 0, 0
			for _, record := range diagnosticLogs(t, &logs) {
				if record["msg"] == "vault HTTP request" {
					requestRecords++
				}
				if record["msg"] != "vault operation" || record["operation"] != "read" {
					continue
				}
				readRecords++
				wantReason := "http_status"
				if tc.status == 404 {
					wantReason = "not_found"
				}
				if tc.status != 200 && (record["status"] != float64(tc.status) || record["reason"] != wantReason || record["level"] != "WARN") {
					t.Fatalf("read failure is not actionable: %#v", record)
				}
			}
			if tc.level != slog.LevelDebug && requestRecords != 0 {
				t.Fatal("request-level logs must be debug-only")
			}
			if tc.level == slog.LevelDebug && requestRecords == 0 {
				t.Fatal("debug omitted request diagnostics")
			}
			wantReads := 1
			if tc.level == slog.LevelInfo && tc.status == 200 {
				wantReads = 0
			}
			if readRecords != wantReads {
				t.Fatalf("read records=%d, want %d", readRecords, wantReads)
			}
		})
	}
}

func TestMaintenanceFailureDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		name, operation, reason string
		status                  int
		health                  map[string]any
	}{
		{"login denied", "auth", "http_status", 403, nil},
		{"renew failed", "renew", "http_status", 500, nil},
		{"health missing", "health", "http_status", 404, nil},
		{"sealed", "health", "sealed", 299, map[string]any{"initialized": true, "sealed": true}},
		{"uninitialized", "health", "uninitialized", 299, map[string]any{"initialized": false}},
		{"removed", "health", "removed_from_cluster", 299, map[string]any{"initialized": true, "removed_from_cluster": true}},
		{"HA unhealthy", "health", "ha_connection_unhealthy", 299, map[string]any{"initialized": true, "ha_connection_healthy": false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/login") && tc.operation != "auth" {
					authJSON(t, w, "diagnostic-token-canary", 60, true)
					return
				}
				if tc.health != nil {
					tc.health["cluster_name"] = "diagnostic-body-canary"
					writeJSON(t, w, tc.status, tc.health)
					return
				}
				writeJSON(t, w, tc.status, map[string]any{"errors": []string{"diagnostic-body-canary"}})
			}))
			defer s.Close()
			c := newClient(t, testConfig(t, s.URL))
			now := time.Now()
			c.now = func() time.Time { return now }
			var logs bytes.Buffer
			c.SetObserver(observe.New(slog.New(slog.NewJSONHandler(&logs, nil))))
			if tc.operation != "auth" {
				if err := c.Check(t.Context()); err != nil {
					t.Fatal(err)
				}
				logs.Reset()
			}
			if tc.operation == "renew" {
				now = now.Add(45 * time.Second)
			}
			_, err := c.maintain(t.Context(), t.Context(), nil, tc.operation == "health")
			if err == nil {
				t.Fatal("maintenance failure was not returned")
			}
			warnings := 0
			for _, record := range diagnosticLogs(t, &logs) {
				if record["level"] != "WARN" {
					continue
				}
				warnings++
				if record["msg"] != "vault retry scheduled" || record["failed_operation"] != tc.operation || record["reason"] != tc.reason {
					t.Fatalf("maintenance diagnosis missing: %#v", record)
				}
				if record["status"] != float64(tc.status) {
					t.Fatalf("HTTP status missing: %#v", record)
				}
			}
			if warnings != 1 {
				t.Fatalf("maintenance logged %d warnings, want one", warnings)
			}
		})
	}
}

func TestTransportFailureDiagnostics(t *testing.T) {
	for _, name := range []string{"TLS", "connection refused", "timeout"} {
		t.Run(name, func(t *testing.T) {
			release := make(chan struct{})
			var s *httptest.Server
			wantReason := ""
			if name == "TLS" {
				s = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { authJSON(t, w, "diagnostic-token-canary", 60, true) }))
				wantReason = "tls_unknown_authority"
			} else {
				s = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					select {
					case <-r.Context().Done():
					case <-release:
					}
				}))
				wantReason = "timeout"
				if name == "connection refused" {
					s.Close()
					wantReason = "connection_refused"
				}
			}
			defer s.Close()
			defer close(release)
			cfg := testConfig(t, s.URL)
			cfg.Timeout = 100 * time.Millisecond
			c := newClient(t, cfg)
			var logs bytes.Buffer
			c.SetObserver(observe.New(slog.New(slog.NewJSONHandler(&logs, nil))))
			if err := c.Check(t.Context()); err == nil {
				t.Fatal("transport failure was not returned")
			}
			found := false
			for _, record := range diagnosticLogs(t, &logs) {
				if record["msg"] == "vault retry scheduled" && record["failed_operation"] == "auth" && record["reason"] == wantReason {
					found = true
				}
			}
			if !found {
				t.Fatalf("missing transport cause %s: %s", wantReason, logs.String())
			}
		})
	}
}

func TestJWTFailureDiagnostics(t *testing.T) {
	for _, reason := range []string{"file_not_found", "jwt_empty"} {
		t.Run(reason, func(t *testing.T) {
			cfg := testConfig(t, "http://127.0.0.1:1")
			if reason == "file_not_found" {
				if err := os.Remove(cfg.Auth.JWTPath); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(cfg.Auth.JWTPath, nil, 0600); err != nil {
				t.Fatal(err)
			}
			c := newClient(t, cfg)
			var logs bytes.Buffer
			c.SetObserver(observe.New(slog.New(slog.NewJSONHandler(&logs, nil))))
			if err := c.Check(t.Context()); !errors.Is(err, backend.ErrUnauthenticated) {
				t.Fatalf("wrong JWT error: %v", err)
			}
			found := false
			for _, record := range diagnosticLogs(t, &logs) {
				if record["msg"] == "vault retry scheduled" && record["reason"] == reason {
					found = true
				}
			}
			if !found {
				t.Fatalf("JWT failure cause missing: %s", logs.String())
			}
		})
	}
}

func TestDeletedSecretDiagnosticsPreserveHTTPStatus(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/login") {
			authJSON(t, w, "diagnostic-token-canary", 3600, true)
			return
		}
		writeJSON(t, w, 200, map[string]any{"data": map[string]any{
			"data":     map[string]any{"api_key": "fixture-value"},
			"metadata": map[string]any{"version": 1, "deletion_time": "2026-12-04T00:00:00Z"},
		}})
	}))
	defer s.Close()
	c := newClient(t, testConfig(t, s.URL))
	var logs bytes.Buffer
	c.SetObserver(observe.New(slog.New(slog.NewJSONHandler(&logs, nil))))
	if _, err := c.Read(t.Context(), "private-mount", "private-path"); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("deleted secret returned: %v", err)
	}
	found := false
	for _, record := range diagnosticLogs(t, &logs) {
		if record["msg"] == "vault operation" && record["operation"] == "read" {
			found = true
			if record["status"] != float64(200) || record["reason"] != "not_found" {
				t.Fatalf("semantic NotFound fabricated an HTTP 404: %#v", record)
			}
		}
	}
	if !found {
		t.Fatal("deleted secret failure not logged")
	}
}

func TestReadDiagnosticSurvivesCache(t *testing.T) {
	for _, missing := range []bool{false, true} {
		t.Run(map[bool]string{false: "http404", true: "fieldMissing"}[missing], func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/login") {
					authJSON(t, w, "diagnostic-token-canary", 3600, true)
					return
				}
				if !missing {
					writeJSON(t, w, 404, map[string]any{"errors": []string{"diagnostic-body-canary"}})
					return
				}
				writeJSON(t, w, 200, map[string]any{"data": map[string]any{"data": map[string]any{"other": "diagnostic-body-canary"}, "metadata": map[string]any{"version": 1}}})
			}))
			defer s.Close()
			c := newClient(t, testConfig(t, s.URL))
			var logs bytes.Buffer
			c.SetObserver(observe.New(slog.New(slog.NewJSONHandler(&logs, nil))))
			resolver, err := cache.New(c, "", cache.Options{})
			if err != nil {
				t.Fatal(err)
			}
			_, err = resolver.Resolve(t.Context(), []backend.Reference{{Mount: "private-mount", Path: "private-path", Key: "private_key"}})
			if !errors.Is(err, backend.ErrNotFound) {
				t.Fatal(err)
			}
			if missing {
				if !errors.Is(err, backend.ErrFieldMissing) || backend.ReadStatus(err) != 0 {
					t.Fatal("field missing confused with HTTP404")
				}
			} else if backend.ReadStatus(err) != 404 || errors.Is(err, backend.ErrFieldMissing) {
				t.Fatal("HTTP404 metadata lost")
			}
			diagnosticLogs(t, &logs)
		})
	}
}
