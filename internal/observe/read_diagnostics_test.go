package observe

import (
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"strings"
	"testing"
)

func TestSafeLabel(t *testing.T) {
	for _, bad := range []string{"", strings.Repeat("x", 129), "hcv:secret/data/key#pem", "Bearer token", "pem\ncontents", "https://vault/path?token=x"} {
		if SafeLabel(bad) != "redacted" {
			t.Fatal("unsafe label accepted")
		}
	}
	if SafeLabel("private_key.pem") != "private_key.pem" {
		t.Fatal("valid field hidden")
	}
}

func TestReferenceAttrsValidation(t *testing.T) {
	valid := backend.Reference{Mount: "kv/team", Path: "entra/service.principal", Key: "private.key.pem"}
	for _, candidate := range []bool{false, true} {
		prefix := ""
		if candidate {
			prefix = "candidate_"
		}
		attrs := ReferenceAttrs(valid, candidate)
		for i, want := range []string{valid.Mount, valid.Path, valid.Key} {
			if attrs[i].Value.String() != want {
				t.Fatalf("metadata changed: %v", attrs)
			}
		}
		for i, key := range []string{"mount", "logical_path", "field"} {
			if attrs[i].Key != prefix+key {
				t.Fatalf("wrong attribution: %v", attrs)
			}
		}
	}
	for _, invalid := range []backend.Reference{
		{Mount: "kv", Path: "../secret", Key: "pem"},
		{Mount: "kv", Path: "path?token=CANARY", Key: "pem"},
		{Mount: "kv", Path: "team/key", Key: "base64(pem)"},
		{Mount: "kv", Path: "team/key", Key: "pem\nCANARY"},
		{Mount: "kv", Path: "team/key", Key: "pem#CANARY"},
		{Mount: "kv/data/injected", Path: "key", Key: "pem"},
		{Mount: "kv", Path: "team/密钥", Key: "pem"},
	} {
		for _, attr := range ReferenceAttrs(invalid, false) {
			if attr.Value.String() != "redacted" {
				t.Fatal("invalid locator metadata logged")
			}
		}
	}
	for _, tc := range []struct {
		ref   backend.Reference
		index int
	}{
		{backend.Reference{Mount: strings.Repeat("m", 129), Path: "path", Key: "pem"}, 0},
		{backend.Reference{Mount: "kv", Path: strings.Repeat("p", 1025), Key: "pem"}, 1},
		{backend.Reference{Mount: "kv", Path: "path", Key: strings.Repeat("k", 129)}, 2},
	} {
		if ReferenceAttrs(tc.ref, false)[tc.index].Value.String() != "redacted" {
			t.Fatal("unbounded metadata logged")
		}
	}
}
