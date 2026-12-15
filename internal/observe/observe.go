// Package observe records bounded, credential-free operational signals.
package observe

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

var (
	operations = [...]string{"vault_request", "auth", "renew", "resolve", "privatejwt_reconcile", "privatejwt_exchange", "privatejwt_vault_write", "privatejwt_gateway_publish"}
	results    = [...]string{"success", "error"}
	cacheKinds = [...]string{"hit", "miss", "eviction"}
	buckets    = [...]float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60}
	discardLog = slog.New(slog.NewJSONHandler(io.Discard, nil))
)

type histogram struct {
	count   uint64
	sum     float64
	buckets [len(buckets)]uint64
}

type snapshot struct {
	operations    [len(operations)][len(results)]histogram
	cache         [len(cacheKinds)]uint64
	authenticated bool
	retries       uint64
	entries       int
}

// Observer is safe for concurrent recording and scraping. Its zero value is
// usable; nil receivers discard observations and logs.
type Observer struct {
	logger *slog.Logger
	mu     sync.Mutex
	state  snapshot
}

// New uses logger for safe, structured lifecycle logs. A nil logger discards logs.
func New(logger *slog.Logger) *Observer {
	return &Observer{logger: logger}
}

// Record observes a completed vault_request, auth, renew, or resolve operation.
// Only success and error results are accepted; unknown labels are discarded.
func (o *Observer) Record(operation, result string, elapsed time.Duration) {
	if o == nil {
		return
	}
	operationIndex, resultIndex := -1, -1
	for i, name := range operations {
		if operation == name {
			operationIndex = i
			break
		}
	}
	for i, name := range results {
		if result == name {
			resultIndex = i
			break
		}
	}
	if operationIndex < 0 || resultIndex < 0 {
		return
	}
	seconds := elapsed.Seconds()
	o.mu.Lock()
	h := &o.state.operations[operationIndex][resultIndex]
	h.count++
	h.sum += seconds
	for i, bound := range buckets {
		if seconds <= bound {
			h.buckets[i]++
			break
		}
	}
	o.mu.Unlock()
}

// Auth records whether a usable Vault token is currently available.
func (o *Observer) Auth(authenticated bool) {
	if o == nil {
		return
	}
	o.mu.Lock()
	o.state.authenticated = authenticated
	o.mu.Unlock()
}

// Retry counts a scheduled background authentication or renewal retry.
func (o *Observer) Retry() {
	if o == nil {
		return
	}
	o.mu.Lock()
	o.state.retries++
	o.mu.Unlock()
}

// Cache counts reference hits, misses and capacity evictions.
// Unknown kinds are discarded rather than becoming metric labels.
func (o *Observer) Cache(kind string, n uint64) {
	if o == nil {
		return
	}
	for i, name := range cacheKinds {
		if kind == name {
			o.mu.Lock()
			o.state.cache[i] += n
			o.mu.Unlock()
			o.Log().Debug("credential cache event", "kind", kind, "count", n)
			return
		}
	}
}

// Entries records the current number of cached credential fields.
func (o *Observer) Entries(n int) {
	if o == nil {
		return
	}
	o.mu.Lock()
	o.state.entries = n
	o.mu.Unlock()
}

// Log returns the configured logger, or a shared discard logger when absent.
func (o *Observer) Log() *slog.Logger {
	if o == nil || o.logger == nil {
		return discardLog
	}
	return o.logger
}

// ServeHTTP exports a consistent snapshot in Prometheus text format. Only fixed
// label values are emitted; request details never enter the metrics registry.
func (o *Observer) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	if o == nil {
		return
	}
	o.mu.Lock()
	state := o.state
	o.mu.Unlock()

	var text strings.Builder
	text.Grow(20000)
	text.WriteString("# HELP openshell_hcv_operations_total Completed operations by outcome.\n# TYPE openshell_hcv_operations_total counter\n")
	for i, operation := range operations {
		for j, result := range results {
			fmt.Fprintf(&text, "openshell_hcv_operations_total{operation=%q,result=%q} %d\n", operation, result, state.operations[i][j].count)
		}
	}
	text.WriteString("# HELP openshell_hcv_operation_duration_seconds Operation latency in seconds.\n# TYPE openshell_hcv_operation_duration_seconds histogram\n")
	for i, operation := range operations {
		for j, result := range results {
			h := state.operations[i][j]
			var cumulative uint64
			for k, bound := range buckets {
				cumulative += h.buckets[k]
				fmt.Fprintf(&text, "openshell_hcv_operation_duration_seconds_bucket{operation=%q,result=%q,le=\"%g\"} %d\n", operation, result, bound, cumulative)
			}
			fmt.Fprintf(&text, "openshell_hcv_operation_duration_seconds_bucket{operation=%q,result=%q,le=\"+Inf\"} %d\n", operation, result, h.count)
			fmt.Fprintf(&text, "openshell_hcv_operation_duration_seconds_sum{operation=%q,result=%q} %g\n", operation, result, h.sum)
			fmt.Fprintf(&text, "openshell_hcv_operation_duration_seconds_count{operation=%q,result=%q} %d\n", operation, result, h.count)
		}
	}
	text.WriteString("# HELP openshell_hcv_vault_authenticated Whether a usable Vault token is available.\n# TYPE openshell_hcv_vault_authenticated gauge\n")
	authenticated := 0
	if state.authenticated {
		authenticated = 1
	}
	fmt.Fprintf(&text, "openshell_hcv_vault_authenticated %d\n", authenticated)
	text.WriteString("# HELP openshell_hcv_vault_retries_total Scheduled background retries.\n# TYPE openshell_hcv_vault_retries_total counter\n")
	fmt.Fprintf(&text, "openshell_hcv_vault_retries_total %d\n", state.retries)
	text.WriteString("# HELP openshell_hcv_cache_events_total Cache reference outcomes and capacity evictions.\n# TYPE openshell_hcv_cache_events_total counter\n")
	for i, kind := range cacheKinds {
		fmt.Fprintf(&text, "openshell_hcv_cache_events_total{kind=%q} %d\n", kind, state.cache[i])
	}
	text.WriteString("# HELP openshell_hcv_cache_entries Currently cached credential fields.\n# TYPE openshell_hcv_cache_entries gauge\n")
	fmt.Fprintf(&text, "openshell_hcv_cache_entries %d\n", state.entries)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	io.WriteString(w, text.String())
}
