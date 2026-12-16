package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// recorded holds what the test server saw for one request.
type recorded struct {
	method string
	path   string
	auth   string
	body   string
}

// newServer starts a test server that records the request and answers with
// the given status and body.
func newServer(t *testing.T, status int, respBody string, rec *recorded) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := new(bytes.Buffer)
		_, _ = body.ReadFrom(r.Body)
		*rec = recorded{method: r.Method, path: r.URL.Path, auth: r.Header.Get("Authorization"), body: body.String()}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(respBody))
	}))
}

// writeToken writes a token file with trailing whitespace, like a mounted
// Secret often does.
func writeToken(t *testing.T, token string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(token+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	return path
}

func runCLI(args []string, stdin string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, strings.NewReader(stdin), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestGetTenantsSendsAuthAndPrintsJSON(t *testing.T) {
	t.Setenv(tokenFileEnv, "")
	var rec recorded
	srv := newServer(t, http.StatusOK, `[{"namespace":"ns1","sa":"gw","role":"r","mapping":[]}]`, &rec)
	defer srv.Close()

	code, stdout, stderr := runCLI([]string{"get", "tenants", "--server", srv.URL, "--token-file", writeToken(t, "s3cr3t-token")}, "")
	if code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, stderr)
	}
	if rec.method != http.MethodGet || rec.path != "/api/v1/tenants" {
		t.Errorf("request = %s %s", rec.method, rec.path)
	}
	if rec.auth != "Bearer s3cr3t-token" {
		t.Errorf("auth header = %q", rec.auth)
	}
	if !strings.Contains(stdout, `"namespace": "ns1"`) {
		t.Errorf("stdout = %q", stdout)
	}
	if strings.Contains(stdout+stderr, "s3cr3t-token") {
		t.Errorf("token leaked into output: %q %q", stdout, stderr)
	}
}

func TestGetValuesPath(t *testing.T) {
	t.Setenv(tokenFileEnv, "")
	var rec recorded
	srv := newServer(t, http.StatusOK, `{"ns1":{"password":"v1"}}`, &rec)
	defer srv.Close()

	code, stdout, stderr := runCLI([]string{"get", "values", "--server", srv.URL, "--token-file", writeToken(t, "tok")}, "")
	if code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, stderr)
	}
	if rec.path != "/api/v1/values" {
		t.Errorf("path = %q", rec.path)
	}
	if !strings.Contains(stdout, `"password": "v1"`) {
		t.Errorf("stdout = %q", stdout)
	}
}

func TestPutTenantsFromFilePreservesBytes(t *testing.T) {
	t.Setenv(tokenFileEnv, "")
	payload := `[{"namespace":"ns1","sa":"gw","role":"r","mapping":[{"key":"k","path":"/v1/secret/data/x","rotation":"60s"}]}]`
	body := filepath.Join(t.TempDir(), "tenants.json")
	if err := os.WriteFile(body, []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}
	var rec recorded
	srv := newServer(t, http.StatusNoContent, "", &rec)
	defer srv.Close()

	code, stdout, stderr := runCLI([]string{"put", "tenants", "-f", body, "--server", srv.URL, "--token-file", writeToken(t, "tok")}, "")
	if code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, stderr)
	}
	if rec.method != http.MethodPut || rec.path != "/api/v1/tenants" {
		t.Errorf("request = %s %s", rec.method, rec.path)
	}
	if rec.body != payload {
		t.Errorf("body not preserved:\n got %q\nwant %q", rec.body, payload)
	}
	if !strings.Contains(stdout, "tenant list replaced") {
		t.Errorf("stdout = %q", stdout)
	}
}

func TestPutTenantsFromStdin(t *testing.T) {
	t.Setenv(tokenFileEnv, "")
	payload := `[]`
	var rec recorded
	srv := newServer(t, http.StatusNoContent, "", &rec)
	defer srv.Close()

	code, _, stderr := runCLI([]string{"put", "tenants", "--server", srv.URL, "--token-file", writeToken(t, "tok")}, payload)
	if code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, stderr)
	}
	if rec.method != http.MethodPut || rec.body != payload {
		t.Errorf("request = %s body %q", rec.method, rec.body)
	}
}

func TestPutTenantsDashReadsStdin(t *testing.T) {
	t.Setenv(tokenFileEnv, "")
	var rec recorded
	srv := newServer(t, http.StatusNoContent, "", &rec)
	defer srv.Close()

	code, _, stderr := runCLI([]string{"put", "tenants", "-f", "-", "--server", srv.URL, "--token-file", writeToken(t, "tok")}, `[{"namespace":"ns1"}]`)
	if code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, stderr)
	}
	if rec.body != `[{"namespace":"ns1"}]` {
		t.Errorf("body = %q", rec.body)
	}
}

func TestPutTenantNamespaceScoped(t *testing.T) {
	t.Setenv(tokenFileEnv, "")
	var rec recorded
	srv := newServer(t, http.StatusNoContent, "", &rec)
	defer srv.Close()

	payload := `{"namespace":"ws1","sa":"gw","role":"r","mapping":[{"key":"k","path":"/v1/secret/data/x","rotation":"60s"}]}`
	code, stdout, stderr := runCLI([]string{"put", "tenant", "ws1", "-f", "-", "--server", srv.URL, "--token-file", writeToken(t, "tok")}, payload)
	if code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, stderr)
	}
	if rec.method != http.MethodPut || rec.path != "/api/v1/tenants/ws1" {
		t.Errorf("request = %s %s", rec.method, rec.path)
	}
	if !strings.Contains(stdout, `tenant "ws1" mapping replaced`) {
		t.Errorf("stdout = %q", stdout)
	}
}

func TestDeleteTenant(t *testing.T) {
	t.Setenv(tokenFileEnv, "")
	var rec recorded
	srv := newServer(t, http.StatusNoContent, "", &rec)
	defer srv.Close()

	code, stdout, stderr := runCLI([]string{"delete", "tenant", "ns1", "--server", srv.URL, "--token-file", writeToken(t, "tok")}, "")
	if code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, stderr)
	}
	if rec.method != http.MethodDelete || rec.path != "/api/v1/tenants/ns1" {
		t.Errorf("request = %s %s", rec.method, rec.path)
	}
	if !strings.Contains(stdout, `tenant "ns1" deleted`) {
		t.Errorf("stdout = %q", stdout)
	}
}

func TestTokenEnvFallback(t *testing.T) {
	var rec recorded
	srv := newServer(t, http.StatusOK, `[]`, &rec)
	defer srv.Close()
	t.Setenv(tokenFileEnv, writeToken(t, "env-token"))

	code, _, stderr := runCLI([]string{"get", "tenants", "--server", srv.URL}, "")
	if code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, stderr)
	}
	if rec.auth != "Bearer env-token" {
		t.Errorf("auth = %q", rec.auth)
	}
}

func TestDefaultTokenFileFallback(t *testing.T) {
	var rec recorded
	srv := newServer(t, http.StatusOK, `[]`, &rec)
	defer srv.Close()
	t.Setenv(tokenFileEnv, "")
	orig := defaultTokenFile
	defaultTokenFile = writeToken(t, "default-token")
	t.Cleanup(func() { defaultTokenFile = orig })

	code, _, stderr := runCLI([]string{"get", "tenants", "--server", srv.URL}, "")
	if code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, stderr)
	}
	if rec.auth != "Bearer default-token" {
		t.Errorf("auth = %q", rec.auth)
	}
}

func TestMissingTokenFailsBeforeRequest(t *testing.T) {
	t.Setenv(tokenFileEnv, "")
	orig := defaultTokenFile
	defaultTokenFile = filepath.Join(t.TempDir(), "absent")
	t.Cleanup(func() { defaultTokenFile = orig })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("server reached without a token")
	}))
	defer srv.Close()

	code, _, stderr := runCLI([]string{"get", "tenants", "--server", srv.URL}, "")
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if !strings.Contains(stderr, "no bearer token") {
		t.Errorf("stderr = %q", stderr)
	}
}

func TestMissingAndEmptyTokenFile(t *testing.T) {
	t.Setenv(tokenFileEnv, "")
	code, _, stderr := runCLI([]string{"get", "tenants", "--token-file", filepath.Join(t.TempDir(), "nope")}, "")
	if code != 1 || !strings.Contains(stderr, "token file") {
		t.Errorf("missing: exit %d stderr %q", code, stderr)
	}
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, []byte("  \n"), 0o400); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runCLI([]string{"get", "tenants", "--token-file", empty}, "")
	if code != 1 || !strings.Contains(stderr, "is empty") {
		t.Errorf("empty: exit %d stderr %q", code, stderr)
	}
}

func TestNon2xxReportsStatusAndBody(t *testing.T) {
	t.Setenv(tokenFileEnv, "")
	for _, tc := range []struct {
		status int
		body   string
	}{
		{http.StatusUnauthorized, "invalid admin token"},
		{http.StatusInternalServerError, "boom"},
		{http.StatusNotFound, ""},
	} {
		var rec recorded
		srv := newServer(t, tc.status, tc.body, &rec)
		code, stdout, stderr := runCLI([]string{"get", "tenants", "--server", srv.URL, "--token-file", writeToken(t, "tok")}, "")
		srv.Close()
		if code != 1 {
			t.Errorf("status %d: exit %d", tc.status, code)
		}
		if stdout != "" {
			t.Errorf("status %d: stdout = %q", tc.status, stdout)
		}
		if !strings.Contains(stderr, strconv.Itoa(tc.status)) {
			t.Errorf("status %d: stderr = %q", tc.status, stderr)
		}
		if tc.body != "" && !strings.Contains(stderr, tc.body) {
			t.Errorf("status %d: stderr missing body: %q", tc.status, stderr)
		}
		if tc.status == http.StatusNotFound && !strings.Contains(stderr, "Not Found") {
			t.Errorf("status 404: stderr missing status text: %q", stderr)
		}
	}
}

func TestUnreachableServer(t *testing.T) {
	t.Setenv(tokenFileEnv, "")
	// Port 1 on the loopback interface refuses connections.
	code, _, stderr := runCLI([]string{"get", "tenants", "--server", "http://127.0.0.1:1", "--token-file", writeToken(t, "tok")}, "")
	if code != 1 || !strings.Contains(stderr, "GET /api/v1/tenants") {
		t.Errorf("exit %d stderr %q", code, stderr)
	}
}

func TestInvalidServerRejected(t *testing.T) {
	t.Setenv(tokenFileEnv, "")
	for _, server := range []string{"ftp://host", "127.0.0.1:9092", "http://", "http://user:pw@host"} {
		code, _, stderr := runCLI([]string{"get", "tenants", "--server", server, "--token-file", writeToken(t, "tok")}, "")
		if code != 1 || !strings.Contains(stderr, "invalid --server") {
			t.Errorf("server %q: exit %d stderr %q", server, code, stderr)
		}
	}
}

func TestInvalidNamespacesRejected(t *testing.T) {
	t.Setenv(tokenFileEnv, "")
	for _, ns := range []string{"", ".", "..", "a/b", `a\b`, "a?b", "a#b", "a%b", "a\nb"} {
		for _, args := range [][]string{
			{"delete", "tenant", ns},
			{"put", "tenant", ns, "-f", "-"},
		} {
			code, _, stderr := runCLI(append(args, "--server", "http://127.0.0.1:1", "--token-file", writeToken(t, "tok")), "")
			if code != 2 || !strings.Contains(stderr, "invalid tenant namespace") {
				t.Errorf("ns %q: exit %d stderr %q", ns, code, stderr)
			}
		}
	}
}

func TestUsageErrors(t *testing.T) {
	t.Setenv(tokenFileEnv, "")
	cases := []struct {
		args     []string
		want     string
		onStdout bool // with no args at all, usage goes to stdout
	}{
		{nil, "Usage:", true},
		{[]string{"bogus"}, "unknown command", false},
		{[]string{"get"}, "want exactly one resource", false},
		{[]string{"get", "tenants", "extra"}, "want exactly one resource", false},
		{[]string{"get", "secrets"}, "want exactly one resource", false},
		{[]string{"put"}, "want 'tenants' or 'tenant NAMESPACE'", false},
		{[]string{"put", "tenant"}, "want 'tenants' or 'tenant NAMESPACE'", false},
		{[]string{"delete"}, "want 'tenant NAMESPACE'", false},
		{[]string{"delete", "tenants", "ns1"}, "want 'tenant NAMESPACE'", false},
		{[]string{"get", "--bogus"}, "unknown flag", false},
		{[]string{"get", "--server"}, "--server requires a value", false},
	}
	for _, tc := range cases {
		code, stdout, stderr := runCLI(tc.args, "")
		if code != 2 {
			t.Errorf("args %v: exit %d, want 2", tc.args, code)
		}
		out := stderr
		if tc.onStdout {
			out = stdout
		}
		if !strings.Contains(out, tc.want) {
			t.Errorf("args %v: output %q missing %q", tc.args, out, tc.want)
		}
	}
}

func TestHelpExitsZero(t *testing.T) {
	for _, args := range [][]string{{"help"}, {"-h"}, {"--help"}, {"get", "-h"}, {"put", "tenant", "ns", "--help"}} {
		code, stdout, _ := runCLI(args, "")
		if code != 0 || !strings.Contains(stdout, "ocbctl manages") {
			t.Errorf("args %v: exit %d stdout %q", args, code, stdout)
		}
	}
}

func TestEmptyBodyRejected(t *testing.T) {
	t.Setenv(tokenFileEnv, "")
	empty := filepath.Join(t.TempDir(), "empty.json")
	if err := os.WriteFile(empty, []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI([]string{"put", "tenants", "-f", empty, "--server", "http://127.0.0.1:1", "--token-file", writeToken(t, "tok")}, "")
	if code != 1 || !strings.Contains(stderr, "JSON input is empty") {
		t.Errorf("exit %d stderr %q", code, stderr)
	}
}

func TestParseFlagsForms(t *testing.T) {
	opts, positional, err := parseFlags([]string{"get", "--server=http://h:1", "-f", "in.json", "tenants", "--", "--server"})
	if err != nil {
		t.Fatal(err)
	}
	if opts.server != "http://h:1" || opts.file != "in.json" {
		t.Errorf("opts = %+v", opts)
	}
	if strings.Join(positional, ",") != "get,tenants,--server" {
		t.Errorf("positional = %v", positional)
	}
	if _, _, err := parseFlags([]string{"-f"}); err == nil || !strings.Contains(err.Error(), "requires a value") {
		t.Errorf("missing value err = %v", err)
	}
	if _, _, err := parseFlags([]string{"--help=x"}); err == nil {
		t.Error("expected --help=x to fail")
	}
}

func TestCheckNamespace(t *testing.T) {
	if err := checkNamespace("t-00000-os-rt2"); err != nil {
		t.Errorf("valid namespace rejected: %v", err)
	}
	for _, ns := range []string{"", ".", "..", "a/b", "a%b"} {
		if err := checkNamespace(ns); err == nil {
			t.Errorf("namespace %q accepted", ns)
		}
	}
}
