package observe

import (
	"bufio"
	"math"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func scrape(observer *Observer) (string, map[string]float64, error) {
	response := httptest.NewRecorder()
	observer.ServeHTTP(response, httptest.NewRequest("GET", "/metrics", nil))
	text := response.Body.String()
	metrics := make(map[string]float64)
	scanner := bufio.NewScanner(strings.NewReader(text))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		key, raw, _ := strings.Cut(line, " ")
		value, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return text, nil, err
		}
		metrics[key] = value
	}
	return text, metrics, scanner.Err()
}

func TestPrometheusCountersAndHistograms(t *testing.T) {
	t.Parallel()
	observer := New(nil)
	observer.Record("vault_request", "success", 5*time.Millisecond)
	observer.Record("vault_request", "success", 10*time.Millisecond)
	observer.Record("vault_request", "success", 75*time.Second)
	observer.Record("vault_request", "error", 250*time.Millisecond)
	observer.Record("auth", "error", time.Second)
	observer.Record("renew", "success", 2*time.Second)
	observer.Record("resolve", "success", 3*time.Second)
	observer.Auth(true)
	observer.Retry()
	observer.Retry()
	observer.Cache("hit", 3)
	observer.Cache("miss", 4)
	observer.Cache("eviction", 1)
	observer.Entries(2)
	observer.Entries(1)

	text, metrics, err := scrape(observer)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]float64{
		`openshell_hcv_operations_total{operation="vault_request",result="success"}`:                             3,
		`openshell_hcv_operations_total{operation="vault_request",result="error"}`:                               1,
		`openshell_hcv_operations_total{operation="auth",result="error"}`:                                        1,
		`openshell_hcv_operations_total{operation="renew",result="success"}`:                                     1,
		`openshell_hcv_operations_total{operation="resolve",result="success"}`:                                   1,
		`openshell_hcv_operation_duration_seconds_bucket{operation="vault_request",result="success",le="0.005"}`: 1,
		`openshell_hcv_operation_duration_seconds_bucket{operation="vault_request",result="success",le="0.01"}`:  2,
		`openshell_hcv_operation_duration_seconds_bucket{operation="vault_request",result="success",le="60"}`:    2,
		`openshell_hcv_operation_duration_seconds_bucket{operation="vault_request",result="success",le="+Inf"}`:  3,
		`openshell_hcv_operation_duration_seconds_sum{operation="vault_request",result="success"}`:               75.015,
		`openshell_hcv_operation_duration_seconds_count{operation="vault_request",result="success"}`:             3,
		`openshell_hcv_operation_duration_seconds_sum{operation="vault_request",result="error"}`:                 0.25,
		`openshell_hcv_operation_duration_seconds_count{operation="vault_request",result="error"}`:               1,
		`openshell_hcv_vault_authenticated`:                                                                      1,
		`openshell_hcv_vault_retries_total`:                                                                      2,
		`openshell_hcv_cache_events_total{kind="hit"}`:                                                           3,
		`openshell_hcv_cache_events_total{kind="miss"}`:                                                          4,
		`openshell_hcv_cache_events_total{kind="eviction"}`:                                                      1,
		`openshell_hcv_cache_entries`:                                                                            1,
	}
	for name, expected := range want {
		if got, ok := metrics[name]; !ok || math.Abs(got-expected) > 1e-9 {
			t.Errorf("%s = %g, present %t; want %g", name, got, ok, expected)
		}
	}
	for _, declaration := range []string{
		"# TYPE openshell_hcv_operations_total counter",
		"# TYPE openshell_hcv_operation_duration_seconds histogram",
		"# TYPE openshell_hcv_vault_authenticated gauge",
		"# TYPE openshell_hcv_vault_retries_total counter",
		"# TYPE openshell_hcv_cache_events_total counter",
		"# TYPE openshell_hcv_cache_entries gauge",
	} {
		if !strings.Contains(text, declaration+"\n") {
			t.Errorf("missing %s", declaration)
		}
	}
	observer.Auth(false)
	_, metrics, err = scrape(observer)
	if err != nil || metrics["openshell_hcv_vault_authenticated"] != 0 {
		t.Fatalf("lost authentication was not reflected: %v, %v", metrics, err)
	}
}

func TestPrometheusRejectsUnboundedLabels(t *testing.T) {
	t.Parallel()
	observer := New(nil)
	const private = "private-credential-path-token"
	observer.Record(private, "error", time.Second)
	observer.Record("auth", private, time.Second)
	observer.Cache(private, 100)
	text, metrics, err := scrape(observer)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text, private) {
		t.Fatal("private label reached metrics")
	}
	for key, value := range metrics {
		if value != 0 {
			t.Errorf("unknown label changed %s to %g", key, value)
		}
	}
}

func TestPrometheusConcurrentSnapshots(t *testing.T) {
	t.Parallel()
	observer := New(nil)
	const workers, iterations = 8, 32
	var group sync.WaitGroup
	start := make(chan struct{})
	for range workers {
		group.Go(func() {
			<-start
			for range iterations {
				observer.Record("vault_request", "success", 250*time.Millisecond)
				observer.Retry()
				observer.Cache("hit", 1)
				observer.Auth(true)
				observer.Entries(1)
			}
		})
	}
	group.Go(func() {
		<-start
		for range iterations {
			_, metrics, err := scrape(observer)
			if err != nil {
				t.Error(err)
				return
			}
			count := metrics[`openshell_hcv_operations_total{operation="vault_request",result="success"}`]
			for _, key := range []string{
				`openshell_hcv_operation_duration_seconds_bucket{operation="vault_request",result="success",le="0.25"}`,
				`openshell_hcv_operation_duration_seconds_bucket{operation="vault_request",result="success",le="+Inf"}`,
				`openshell_hcv_operation_duration_seconds_count{operation="vault_request",result="success"}`,
			} {
				if metrics[key] != count {
					t.Errorf("inconsistent snapshot: %s = %g, operations = %g", key, metrics[key], count)
				}
			}
		}
	})
	close(start)
	group.Wait()
	_, metrics, err := scrape(observer)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		`openshell_hcv_operations_total{operation="vault_request",result="success"}`,
		`openshell_hcv_operation_duration_seconds_count{operation="vault_request",result="success"}`,
		`openshell_hcv_vault_retries_total`,
		`openshell_hcv_cache_events_total{kind="hit"}`,
	} {
		if got := metrics[key]; got != workers*iterations {
			t.Errorf("%s = %g, want %d", key, got, workers*iterations)
		}
	}
}

func TestNilObserverDiscardsSignals(t *testing.T) {
	t.Parallel()
	var observer *Observer
	observer.Record("resolve", "error", time.Second)
	observer.Auth(true)
	observer.Retry()
	observer.Cache("hit", 3)
	observer.Entries(2)
	observer.Log().Error("discarded credential error")
	response := httptest.NewRecorder()
	observer.ServeHTTP(response, httptest.NewRequest("GET", "/metrics", nil))
	if response.Body.Len() != 0 || len(response.Header()) != 0 {
		t.Fatal("nil observer emitted metrics")
	}
}
