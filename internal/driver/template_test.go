package driver

import (
	"context"
	"strings"
	"testing"

	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/credentials/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/cache"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestProviderTemplate(t *testing.T) {
	reads := 0
	r, err := cache.New(readerFunc(func(context.Context, string, string) (map[string]any, error) {
		reads++
		return map[string]any{"api_key": "aGVsbG8K", "a-b.c": "  TEST ", "bad": "sentinel!"}, nil
	}), "", cache.Options{})
	if err != nil {
		t.Fatal(err)
	}
	d := testDriver(t, r, false)
	const prefix = "hcv:secret/data/team/a#"
	req := &pb.ResolveCredentialsRequest{}
	for _, tc := range []struct{ name, key string }{
		{"RAW", "api_key"}, {"DECODED", "base64(api_key)"}, {"TEMPLATE", `{{ .Data.data.api_key | base64Decode | trimSpace | upper | replace "H" "Y" | toJSON }}`}, {"INDEX", `{{ index .Data.data "a-b.c" | trimSpace | lower }}`},
	} {
		req.Credentials = append(req.Credentials, stored(t, d, tc.name, prefix+tc.key))
	}
	out, err := d.ResolveCredentials(t.Context(), req)
	if err != nil || reads != 1 {
		t.Fatalf("resolve %v reads %d", err, reads)
	}
	for i, want := range []string{"aGVsbG8K", "hello\n", `"YELLO"`, "test"} {
		if out.Credentials[i].Value != want {
			t.Errorf("wrong result at %d", i)
		}
	}
	req.Credentials = append(req.Credentials, stored(t, d, "BAD", prefix+"{{ .Data.data.bad | base64Decode }}"))
	if out, err := d.ResolveCredentials(t.Context(), req); out != nil || status.Code(err) != codes.FailedPrecondition || strings.Contains(err.Error(), "sentinel") {
		t.Fatal("expected redacted whole batch failure")
	}
	d.options.Resolvers = func(string) Resolver { return r }
	d.options.AuthorizeField = func(ws string, ref backend.Reference) bool { return ws == "tenant" && ref.Key == "api_key" }
	if _, err := d.authorizedReference(prefix+"{{ .Data.data.api_key | base64Decode }}", "tenant"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.authorizedReference(prefix+"{{ .Data.data.other | base64Decode }}", "tenant"); status.Code(err) != codes.PermissionDenied {
		t.Fatal("unauthorized key accepted")
	}
}

func TestRestrictedTemplate(t *testing.T) {
	for _, s := range []string{`{{ secret "x" }}`, `{{ env "HOME" }}`, `{{ file "x" }}`, `{{ .Data.data }}`, `{{ .Data.data.a | printf }}`, `{{ .Data.data.a | replace "" "x" }}`, `{{ index .Data.data "../x" }}`, `{{ $x := .Data.data.a }}`, `{{ .Data.data.a }}{{ .Data.data.b }}`, `{{ range .Data }}{{ end }}`, `{{ .Data.data.a | lower .Data.data.b }}`, `{{ .Data.data.a` + strings.Repeat(" | upper", 9) + " }}"} {
		if _, err := ParseReference("hcv:secret/data/team/a#" + s); status.Code(err) != codes.InvalidArgument {
			t.Errorf("accepted %q", s)
		}
	}
	_, f, err := compileSelector(`{{ .Data.data.x | replace "x" "xx" }}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.apply(strings.Repeat("x", maxTemplateBytes)); status.Code(err) != codes.FailedPrecondition {
		t.Fatal("expected expansion limit")
	}
}
