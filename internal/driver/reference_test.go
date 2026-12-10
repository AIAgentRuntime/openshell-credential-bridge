package driver

import (
	"testing"

	model "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestReference(t *testing.T) {
	t.Parallel()
	valid := map[string]backend.Reference{
		"hcv:secret/data/teams/team-a/ado/user1#pat": {Mount: "secret", Path: "teams/team-a/ado/user1", Key: "pat"},
		"hcv:kv/data/new-path#new_key":               {Mount: "kv", Path: "new-path", Key: "new_key"},
		"hcv:kv/data/a.b/c-d#client.secret":          {Mount: "kv", Path: "a.b/c-d", Key: "client.secret"},
		"hcv:kv/data/data/app#token":                 {Mount: "kv", Path: "data/app", Key: "token"},
		"hcv:12345/global/app/kv/data/key#key":       {Mount: "12345/global/app/kv", Path: "key", Key: "key"},
		"hcv:global/app/kv/data/team/key#pat":        {Mount: "global/app/kv", Path: "team/key", Key: "pat"},
	}
	for s, want := range valid {
		t.Run(s, func(t *testing.T) {
			got, err := ParseReference(s)
			if err != nil || got != want {
				t.Fatalf("ParseReference = %v, %v; want %v", got, err, want)
			}
		})
	}
	invalid := []string{
		"", "raw-token", "hcv:", "hcv:/data/p#k", "hcv:secret/a#k",
		"hcv:secret/data#k", "hcv:secret/data/#k", "hcv:secret/metadata/p#k",
		"hcv:secret/data/a#", "hcv:secret/data/a#k#x", "hcv:secret/data/a/../b#k",
		"hcv:secret/data/./a#k", "hcv:secret/data//a#k", "hcv:secret/data/a/#k",
		"hcv:secret/data/a%2fb#k", "hcv:secret/data/a?version=1#k",
		"hcv:https://vault/data/p#k", "hcv:secret/data/a#nested/key",
		"hcv:secret/data/a#k\n", " hcv:secret/data/a#k", "hcv:secret/data/a\\b#k",
		"hcv:/global/app/kv/data/key#key", "hcv:12345//kv/data/key#key",
		"hcv:12345/../kv/data/key#key", "hcv:12345/kv//data/key#key",
		"hcv:12345%2Fkv/data/key#key", "hcv:12345/kv/metadata/key#key",
	}
	for _, s := range invalid {
		t.Run("reject/"+s, func(t *testing.T) {
			if _, err := ParseReference(s); status.Code(err) != codes.InvalidArgument {
				t.Fatalf("code=%v", status.Code(err))
			}
		})
	}
}

func TestNestedMountAuthorization(t *testing.T) {
	t.Parallel()
	d := testDriver(t, nil, false)
	d.options.AllowedPrefixes = []backend.Prefix{
		{Mount: "12345/global/app/kv", Prefix: "key"},
		{Mount: "12345/global/app/kv", Prefix: "team/"},
	}
	for _, tc := range []struct {
		reference string
		code      codes.Code
	}{
		{"hcv:12345/global/app/kv/data/key#key", codes.OK},
		{"hcv:12345/global/app/kv/data/team/key#key", codes.OK},
		{"hcv:12345/global/app/kv/data/key2#key", codes.PermissionDenied},
		{"hcv:12345/global/app/kv/data/key/child#key", codes.PermissionDenied},
		{"hcv:12345/global/app/kv/data/team-other/key#key", codes.PermissionDenied},
		{"hcv:12345/global/app/kv-other/data/key#key", codes.PermissionDenied},
		{"hcv:12345/data/global/app/kv/data/key#key", codes.PermissionDenied},
	} {
		t.Run(tc.reference, func(t *testing.T) {
			if _, err := d.authorizedReference(tc.reference, ""); status.Code(err) != tc.code {
				t.Fatalf("code=%v, want %v", status.Code(err), tc.code)
			}
		})
	}
}

func TestWholeMountAuthorization(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		scopes []backend.Prefix
		want   codes.Code
	}{
		{"empty", []backend.Prefix{{Mount: "12345/global/app/kv", Prefix: ""}}, codes.OK},
		{"star", []backend.Prefix{{Mount: "12345/global/app/kv", Prefix: "*"}}, codes.OK},
		{"deny all", nil, codes.PermissionDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := testDriver(t, nil, false)
			d.options.AllowedPrefixes = tc.scopes
			for _, reference := range []string{
				"hcv:12345/global/app/kv/data/key#key",
				"hcv:12345/global/app/kv/data/team/key#token",
				"hcv:12345/global/app/kv/data/outside/deep/key#password",
			} {
				if _, err := d.authorizedReference(reference, ""); status.Code(err) != tc.want {
					t.Fatalf("%s: code=%v, want %v", reference, status.Code(err), tc.want)
				}
			}
			for _, reference := range []string{
				"hcv:12345/global/app/kv-other/data/key#key",
				"hcv:12345/data/global/app/kv/data/key#key",
			} {
				if _, err := d.authorizedReference(reference, ""); status.Code(err) != codes.PermissionDenied {
					t.Fatalf("foreign mount accepted: %s: %v", reference, err)
				}
			}
			for _, reference := range []string{
				"hcv:12345/global/app/kv/data/../key#key",
				"hcv:/12345/global/app/kv/data/key#key",
			} {
				if _, err := d.authorizedReference(reference, ""); status.Code(err) != codes.InvalidArgument {
					t.Fatalf("malformed reference accepted: %s: %v", reference, err)
				}
			}
		})
	}
}

func TestHandleBinding(t *testing.T) {
	t.Parallel()
	d := testDriver(t, nil, true)
	o := rpcOwner("tenant", "uuid", "provider", "API_KEY")
	h := stored(t, d, "API_KEY", "managed-value").Handle
	if key, err := d.parseHandle(h, o); err != nil || key.ID == "" {
		t.Fatalf("roundtrip failed: %v", err)
	}
	for _, field := range []string{"workspace", "id", "provider", "key"} {
		t.Run(field, func(t *testing.T) {
			other := o
			switch field {
			case "workspace":
				other.Workspace = "other"
			case "id":
				other.ProviderID = "other"
			case "provider":
				other.Provider = "other"
			case "key":
				other.CredentialKey = "OTHER"
			}
			if _, err := d.parseHandle(h, other); status.Code(err) != codes.PermissionDenied {
				t.Fatalf("code=%v", status.Code(err))
			}
		})
	}
	for _, bad := range []*model.CredentialHandle{nil, {Driver: "other", Handle: h.Handle}, {Driver: Name, Handle: "hcv1:obsolete"}, {Driver: Name, Handle: "db:v2:unsupported"}} {
		if _, err := d.parseHandle(bad, o); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("invalid handle code=%v", status.Code(err))
		}
	}
}

func TestAuthorizedReferenceWorkspacePrefixes(t *testing.T) {
	d := testDriver(t, nil, false)
	d.options.AllowedPrefixes = []backend.Prefix{{Mount: "secret", Prefix: "t-itamid-os-1/"}}
	d.options.WorkspacePrefixes = func(workspace string) ([]backend.Prefix, bool) {
		if workspace == "t-itamid-os-1-rt1" {
			return []backend.Prefix{{Mount: "secret", Prefix: "t-itamid-os-1/"}}, true
		}
		return nil, false // not onboarded: global list only
	}

	// Inside the tenant prefix: allowed for the onboarded runtime.
	if _, err := d.authorizedReference("hcv:secret/data/t-itamid-os-1/ado#pat", "t-itamid-os-1-rt1"); err != nil {
		t.Fatalf("same-tenant reference refused: %v", err)
	}
	// Another tenant's prefix passes the global list only if listed; here it
	// is not, so even a non-onboarded workspace is denied.
	if _, err := d.authorizedReference("hcv:secret/data/t-other/ado#pat", "t-itamid-os-1-rt1"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant reference not denied: %v", err)
	}

	// A workspace onboarded under a narrower prefix is confined even when the
	// global list is wider.
	d.options.AllowedPrefixes = []backend.Prefix{{Mount: "secret", Prefix: "*"}}
	d.options.WorkspacePrefixes = func(string) ([]backend.Prefix, bool) {
		return []backend.Prefix{{Mount: "secret", Prefix: "t-itamid-os-1/"}}, true
	}
	if _, err := d.authorizedReference("hcv:secret/data/t-other/ado#pat", "t-itamid-os-1-rt1"); status.Code(err) != codes.PermissionDenied {
		t.Fatal("onboarded workspace escaped its narrowed prefixes")
	}
	if _, err := d.authorizedReference("hcv:secret/data/t-itamid-os-1/ado#pat", "t-itamid-os-1-rt1"); err != nil {
		t.Fatalf("allowed reference refused: %v", err)
	}
}
