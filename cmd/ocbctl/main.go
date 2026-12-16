// Command ocbctl manages the OpenShell Credential Bridge tenant mapping API.
// It ships in the runtime image as /ocbctl so tenant configuration can be
// handled inside the container without curl. Standard library only.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	defaultServer  = "http://127.0.0.1:9092"
	tokenFileEnv   = "OCB_TOKEN_FILE"
	requestTimeout = 15 * time.Second
)

// defaultTokenFile is the chart's in-pod mount path for the admin token; a
// var so tests can redirect it.
var defaultTokenFile = "/etc/credentials-admin/token"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run executes one ocbctl invocation and returns the process exit code:
// 0 success, 1 request or file error, 2 usage error.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 2
	}
	switch args[0] {
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	case "get", "put", "delete":
		return runResource(args[0], args[1:], stdin, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "ocbctl: unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func runResource(cmd string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	opts, positional, err := parseFlags(args)
	if err != nil {
		fmt.Fprintf(stderr, "ocbctl %s: %v\n\n", cmd, err)
		printUsage(stderr)
		return 2
	}
	if opts.help {
		printUsage(stdout)
		return 0
	}
	switch cmd {
	case "get":
		return doGet(opts, positional, stdout, stderr)
	case "put":
		return doPut(opts, positional, stdin, stdout, stderr)
	default:
		return doDelete(opts, positional, stdout, stderr)
	}
}

func doGet(opts options, positional []string, stdout, stderr io.Writer) int {
	var path string
	if len(positional) == 1 && positional[0] == "tenants" {
		path = "/api/v1/tenants"
	} else if len(positional) == 1 && positional[0] == "values" {
		path = "/api/v1/values"
	} else {
		fmt.Fprintf(stderr, "ocbctl get: want exactly one resource: tenants or values\n\n")
		printUsage(stderr)
		return 2
	}
	client, err := newClient(opts)
	if err != nil {
		return fail(stderr, err)
	}
	body, err := client.request(http.MethodGet, path, nil)
	if err != nil {
		return fail(stderr, err)
	}
	writeJSON(stdout, body)
	return 0
}

func doPut(opts options, positional []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var path, done string
	switch {
	case len(positional) == 1 && positional[0] == "tenants":
		path = "/api/v1/tenants"
		done = "tenant list replaced"
	case len(positional) == 2 && positional[0] == "tenant":
		ns := positional[1]
		if err := checkNamespace(ns); err != nil {
			return usageFail(stderr, err)
		}
		path = "/api/v1/tenants/" + ns
		done = fmt.Sprintf("tenant %q mapping replaced", ns)
	default:
		fmt.Fprintf(stderr, "ocbctl put: want 'tenants' or 'tenant NAMESPACE'\n\n")
		printUsage(stderr)
		return 2
	}
	body, err := readBody(opts.file, stdin)
	if err != nil {
		return fail(stderr, err)
	}
	client, err := newClient(opts)
	if err != nil {
		return fail(stderr, err)
	}
	if _, err := client.request(http.MethodPut, path, body); err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintln(stdout, done)
	return 0
}

func doDelete(opts options, positional []string, stdout, stderr io.Writer) int {
	if len(positional) != 2 || positional[0] != "tenant" {
		fmt.Fprintf(stderr, "ocbctl delete: want 'tenant NAMESPACE'\n\n")
		printUsage(stderr)
		return 2
	}
	ns := positional[1]
	if err := checkNamespace(ns); err != nil {
		return usageFail(stderr, err)
	}
	client, err := newClient(opts)
	if err != nil {
		return fail(stderr, err)
	}
	if _, err := client.request(http.MethodDelete, "/api/v1/tenants/"+ns, nil); err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "tenant %q deleted\n", ns)
	return 0
}

// client talks to the management API with one bearer token.
type client struct {
	server     *url.URL
	token      string
	httpClient *http.Client
}

func newClient(opts options) (*client, error) {
	server, err := parseServer(opts.server)
	if err != nil {
		return nil, err
	}
	token, err := resolveToken(opts.tokenFile)
	if err != nil {
		return nil, err
	}
	return &client{server: server, token: token, httpClient: &http.Client{Timeout: requestTimeout}}, nil
}

// request performs one API call and returns the response body. Non-2xx
// responses become errors that include the status and the server message;
// the bearer token is never part of any message.
func (c *client) request(method, path string, body []byte) ([]byte, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, c.server.JoinPath(strings.Trim(path, "/")).String(), rdr)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("%s %s: read response: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := resp.Status
		if detail := strings.TrimSpace(string(respBody)); detail != "" {
			msg += ": " + detail
		}
		return nil, fmt.Errorf("%s %s: %s", method, path, msg)
	}
	return respBody, nil
}

// options holds the parsed flags. Flags may appear before or after the
// positional arguments, which the stdlib flag package does not support.
type options struct {
	server    string
	tokenFile string
	file      string
	help      bool
}

func parseFlags(args []string) (options, []string, error) {
	opts := options{server: defaultServer}
	var positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return opts, append(positional, args[i+1:]...), nil
		}
		if arg == "-" || !strings.HasPrefix(arg, "-") {
			positional = append(positional, arg)
			continue
		}
		name, value, hasValue := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		var err error
		switch name {
		case "h", "help":
			if hasValue {
				err = fmt.Errorf("--%s does not take a value", name)
			} else {
				opts.help = true
			}
		case "f", "file":
			value, err = takeValue(args, &i, name, value, hasValue)
			if err == nil {
				opts.file = value
			}
		case "server":
			value, err = takeValue(args, &i, name, value, hasValue)
			if err == nil {
				opts.server = value
			}
		case "token-file":
			value, err = takeValue(args, &i, name, value, hasValue)
			if err == nil {
				opts.tokenFile = value
			}
		default:
			err = fmt.Errorf("unknown flag %q", arg)
		}
		if err != nil {
			return opts, nil, err
		}
	}
	return opts, positional, nil
}

func takeValue(args []string, i *int, name, value string, hasValue bool) (string, error) {
	if hasValue {
		return value, nil
	}
	if *i+1 >= len(args) {
		return "", fmt.Errorf("--%s requires a value", name)
	}
	*i++
	return args[*i], nil
}

func parseServer(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid --server %q: %w", raw, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("invalid --server %q: want an http(s) URL such as %s", raw, defaultServer)
	}
	return u, nil
}

// resolveToken reads the bearer token from --token-file, then $OCB_TOKEN_FILE,
// then the in-pod chart mount. Trailing whitespace is trimmed like the driver
// does. The token value is only ever held in memory here.
func resolveToken(flagPath string) (string, error) {
	path := flagPath
	if path == "" {
		path = os.Getenv(tokenFileEnv)
	}
	if path == "" {
		if _, err := os.Stat(defaultTokenFile); err == nil {
			path = defaultTokenFile
		}
	}
	if path == "" {
		return "", fmt.Errorf("no bearer token: pass --token-file, set %s, or place the token at %s", tokenFileEnv, defaultTokenFile)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("token file %s: %w", path, err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return "", fmt.Errorf("token file %s is empty", path)
	}
	return token, nil
}

// readBody returns the JSON payload for a PUT: -f FILE, or stdin when -f is
// omitted or "-". Bytes pass through unchanged so the stored JSON is exact.
func readBody(file string, stdin io.Reader) ([]byte, error) {
	var (
		body []byte
		err  error
	)
	if file == "" || file == "-" {
		if fi, err := statIfPossible(stdin); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
			return nil, errors.New("no JSON input: pass -f FILE or pipe JSON into stdin")
		}
		if body, err = io.ReadAll(stdin); err != nil {
			return nil, fmt.Errorf("read stdin: %w", err)
		}
	} else {
		if body, err = os.ReadFile(file); err != nil {
			return nil, fmt.Errorf("read %s: %w", file, err)
		}
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, errors.New("JSON input is empty")
	}
	return body, nil
}

func statIfPossible(r io.Reader) (os.FileInfo, error) {
	if f, ok := r.(interface{ Stat() (os.FileInfo, error) }); ok {
		return f.Stat()
	}
	return nil, errors.New("cannot stat input")
}

// checkNamespace rejects values that could change the request URL: path
// separators, empty segments, query/fragment/userinfo markers and control
// characters. Kubernetes namespace rules are stricter; this only guards the
// URL the CLI builds.
func checkNamespace(ns string) error {
	if ns == "" || ns == "." || ns == ".." || strings.ContainsAny(ns, `/\?#%`) {
		return fmt.Errorf("invalid tenant namespace %q", ns)
	}
	for _, r := range ns {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("invalid tenant namespace %q", ns)
		}
	}
	return nil
}

// writeJSON prints a response body, pretty-printing JSON without re-encoding
// it so numbers and string content survive byte-for-byte.
func writeJSON(w io.Writer, body []byte) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return
	}
	if trimmed[0] == '{' || trimmed[0] == '[' {
		var buf bytes.Buffer
		if err := json.Indent(&buf, trimmed, "", "  "); err == nil {
			fmt.Fprintln(w, buf.String())
			return
		}
	}
	fmt.Fprintln(w, string(trimmed))
}

func fail(stderr io.Writer, err error) int {
	fmt.Fprintf(stderr, "ocbctl: %v\n", err)
	return 1
}

func usageFail(stderr io.Writer, err error) int {
	fmt.Fprintf(stderr, "ocbctl: %v\n\n", err)
	printUsage(stderr)
	return 2
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `ocbctl manages the OpenShell Credential Bridge tenant mapping API.

Usage:
  ocbctl get tenants              show configured tenants (tokens redacted)
  ocbctl get values               show current in-memory values
  ocbctl put tenants [-f FILE]    replace the full tenant list
  ocbctl put tenant NS [-f FILE]  replace one tenant mapping set (broker mode)
  ocbctl delete tenant NS         remove one tenant and drop its values
  ocbctl help                     show this help

Flags (accepted before or after the command):
  --server URL        management API base URL (default `+defaultServer+`)
  --token-file FILE   bearer token file; falls back to $`+tokenFileEnv+`, then
                      `+defaultTokenFile+` when it exists
  -f FILE             JSON body file for put; "-" or omitted reads stdin
  -h, --help          show help

The bearer token is never printed. Exit status: 0 success, 1 request or file
error, 2 usage error. Inside the Bridge pod:
  kubectl -n NAMESPACE exec GATEWAY-POD -c credential-bridge -- /ocbctl get tenants
`)
}
