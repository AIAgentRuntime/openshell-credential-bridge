package driver

import (
	"encoding/hex"
	"strings"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/hcv"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Provider credentials support transforms. The caller validates the unwrapped
// reference with the shared parser before using it.
type fieldTransform func(string) ([]byte, error)

func splitTransform(value string) (string, fieldTransform, error) {
	invalid := status.Error(codes.InvalidArgument, "invalid credential field transform")
	if len(value) > 4096 {
		return "", nil, invalid
	}
	location, selector, _ := strings.Cut(value, "#")
	if strings.HasPrefix(selector, "{{") {
		key, transform, err := compileSelector(selector)
		if err != nil {
			return "", nil, invalid
		}
		return location + "#" + key, transform, nil
	}
	name, arg, wrapped := strings.Cut(selector, "(")
	if !wrapped {
		return value, nil, nil
	}
	key, closed := strings.CutSuffix(arg, ")")
	if !closed {
		return "", nil, invalid
	}
	var transform fieldTransform
	switch name {
	case "base64":
		transform = hcv.DecodeBase64
	case "base64url":
		transform = decodeURL
	case "hex":
		transform = hex.DecodeString
	case "json":
		transform = compactJSON
	default:
		return "", nil, invalid
	}
	return location + "#" + key, transform, nil
}

func decodeURL(value string) ([]byte, error)                { return hcv.DecodeURL(value) }
func compactJSON(value string) ([]byte, error)              { return hcv.CompactJSON(value) }
func (f fieldTransform) apply(value string) (string, error) { return hcv.Transform(f).Apply(value) }
