package hcv

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"strings"
	"unicode/utf8"
)

// Transform validates decoded text before it reaches a credential consumer.
type Transform func(string) ([]byte, error)

func DecodeURL(value string) ([]byte, error) {
	if strings.Contains(value, "=") {
		return base64.URLEncoding.Strict().DecodeString(value)
	}
	return base64.RawURLEncoding.Strict().DecodeString(value)
}

func CompactJSON(value string) ([]byte, error) {
	var out bytes.Buffer
	err := json.Compact(&out, []byte(value))
	return out.Bytes(), err
}

func (f Transform) Apply(value string) (string, error) {
	if f == nil {
		return value, nil
	}
	data, err := f(value)
	if err != nil || len(data) == 0 || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return "", status.Error(codes.FailedPrecondition, "credential field transform failed: expected valid encoded text")
	}
	return string(data), nil
}

// SplitPrivateKey accepts only explicit Base64 wrappers and validates the raw locator.
func SplitPrivateKey(value string) (string, Transform, error) {
	plain := value
	var transform Transform
	location, selector, _ := strings.Cut(value, "#")
	if name, arg, wrapped := strings.Cut(selector, "("); wrapped {
		key, closed := strings.CutSuffix(arg, ")")
		if !closed {
			return "", nil, status.Error(codes.InvalidArgument, "invalid private key transform")
		}
		switch name {
		case "base64":
			transform = DecodeBase64
		case "base64url":
			transform = DecodeURL
		default:
			return "", nil, status.Error(codes.InvalidArgument, "invalid private key transform")
		}
		plain = location + "#" + key
	}
	if _, err := ParseReference(plain); err != nil {
		return "", nil, err
	}
	return plain, transform, nil
}

// DecodeBase64 uses strict standard padded Base64 decoding.
func DecodeBase64(value string) ([]byte, error) {
	return base64.StdEncoding.Strict().DecodeString(value)
}
