package privatejwt

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	datamodel "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/observe"
)

func TestObservabilityLifecycleIsStructuredAndRedacted(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	gatewayFake := &fakeControllerGateway{
		providers: []*datamodel.Provider{testProvider("provider-1", "provider-one")},
		profile:   testProfile(),
	}
	reader := &fakeControllerReader{values: []string{"private-key-secret"}}
	controller, err := NewController(
		[]Registration{testRegistration("vault")},
		[]Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}},
		reader,
		nil,
		logger,
		observe.New(nil),
	)
	if err != nil {
		t.Fatal(err)
	}
	controller.minterFactory = func(Contract) (Minter, error) {
		return fakeControllerMinter{}, nil
	}
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])

	output := logs.String()
	for _, event := range []string{
		`"msg":"private_key_jwt source_read_succeeded"`,
		`"msg":"private_key_jwt token_exchange_started"`,
		`"msg":"private_key_jwt token_exchange_succeeded"`,
		`"msg":"private_key_jwt gateway_generation_publish_started"`,
		`"msg":"private_key_jwt gateway_generation_publish_succeeded"`,
	} {
		if !strings.Contains(output, event) {
			t.Fatalf("missing lifecycle event %s: %s", event, output)
		}
	}
	for _, secret := range []string{
		"private-key-secret",
		"access-private-key-secret",
		"hcv:secret/data/keys#private_key",
		"hcv:secret/data/tokens#access_token",
	} {
		if strings.Contains(output, secret) {
			t.Fatalf("sensitive value leaked in lifecycle logs: %s", output)
		}
	}
	if !strings.Contains(output, `"supervisor_applied":false`) {
		t.Fatalf("publication did not state asynchronous application boundary: %s", output)
	}
}

func TestObservabilityTokenEndpointCategoryOmitsErrorBody(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	gatewayFake := &fakeControllerGateway{
		providers: []*datamodel.Provider{testProvider("provider-1", "provider-one")},
		profile:   testProfile(),
	}
	controller, err := NewController(
		[]Registration{testRegistration("vault")},
		[]Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}},
		&fakeControllerReader{values: []string{"private-key-secret"}},
		nil,
		logger,
		observe.New(nil),
	)
	if err != nil {
		t.Fatal(err)
	}
	controller.minterFactory = func(Contract) (Minter, error) {
		return nil, &TokenEndpointError{Category: "status", StatusCode: 503}
	}
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])

	output := logs.String()
	if !strings.Contains(output, `"msg":"private_key_jwt token_exchange_failed"`) ||
		!strings.Contains(output, `"error_category":"token_http_status"`) ||
		!strings.Contains(output, `"http_status":503`) {
		t.Fatalf("missing sanitized token endpoint diagnostics: %s", output)
	}
	if strings.Contains(output, "upstream-error-body") || strings.Contains(output, "response_body") {
		t.Fatalf("upstream error body leaked in logs: %s", output)
	}
}
