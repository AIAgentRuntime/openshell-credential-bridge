package driver

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Only provider credentials support transforms. Mapping keys and private JWT
// locators keep the plain hcv grammar. The caller validates the unwrapped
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
		transform = base64.StdEncoding.Strict().DecodeString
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

func decodeURL(value string) ([]byte, error) {
	if strings.Contains(value, "=") {
		return base64.URLEncoding.Strict().DecodeString(value)
	}
	return base64.RawURLEncoding.Strict().DecodeString(value)
}

func compactJSON(value string) ([]byte, error) {
	var out bytes.Buffer
	err := json.Compact(&out, []byte(value))
	return out.Bytes(), err
}

func (f fieldTransform) apply(value string) (string, error) {
	if f == nil {
		return value, nil
	}
	data, err := f(value)
	if err != nil || len(data) == 0 || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return "", status.Error(codes.FailedPrecondition, "credential field transform failed: expected valid encoded text")
	}
	return string(data), nil
}
