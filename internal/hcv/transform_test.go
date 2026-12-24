package hcv

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestPrivateKeyDecode(t *testing.T) {
	pem := "-----BEGIN PRIVATE KEY-----\nfixture\n-----END PRIVATE KEY-----\n"
	for _, name := range []string{"raw", "base64", "base64url"} {
		ref := "hcv:secret/data/key#pem"
		value := pem
		if name != "raw" {
			ref = "hcv:secret/data/key#" + name + "(pem)"
			value = base64.StdEncoding.EncodeToString([]byte(pem))
			if name == "base64url" {
				value = base64.RawURLEncoding.EncodeToString([]byte(pem))
			}
		}
		plain, transform, err := SplitPrivateKey(ref)
		if err != nil || plain != "hcv:secret/data/key#pem" {
			t.Fatal(err)
		}
		got, err := transform.Apply(value)
		if err != nil || got != pem {
			t.Fatal("PEM changed", err)
		}
	}
	_, transform, _ := SplitPrivateKey("hcv:secret/data/key#base64(pem)")
	for _, invalid := range []string{"", "!secret-invalid!", "Zg", "Zh==", "AA==", "/w=="} {
		_, err := transform.Apply(invalid)
		if err == nil {
			t.Fatal("invalid text accepted")
		}
		if strings.Contains(err.Error(), invalid) && invalid != "" {
			t.Fatal("value disclosed")
		}
	}
}
