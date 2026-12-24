package privatejwt

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	datamodel "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/hcv"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCertificateAssertionExchange(t *testing.T) {
	pem, key := makeRSAKey(t)
	now := time.Unix(1700000000, 0)
	thumb := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for _, encoding := range []string{"raw", "base64", "base64url"} {
		keyPEM := pem
		if encoding != "raw" {
			stored := base64.StdEncoding.EncodeToString([]byte(pem))
			if encoding == "base64url" {
				stored = base64.RawURLEncoding.EncodeToString([]byte(pem))
			}
			_, transform, err := hcv.SplitPrivateKey("hcv:secret/data/key#" + encoding + "(pem)")
			if err != nil {
				t.Fatal(err)
			}
			keyPEM, err = transform.Apply(stored)
			if err != nil {
				t.Fatal(err)
			}
		}
		for _, scenario := range []struct{ algorithm, audience string }{{"", ""}, {"RS256", ""}, {"PS256", ""}, {"PS256", "https://custom.example/audience"}} {
			alg := scenario.algorithm
			t.Run(encoding+"/algorithm="+alg+"/audience="+scenario.audience, func(t *testing.T) {
				cfg := Config{Audience: scenario.audience, ClientID: "app-id", AssertionTTL: 120 * time.Second, TokenTimeout: time.Second, AssertionAlgorithm: alg, Scope: "499b84ac-1321-427f-aa17-267ca6975798/.default"}
				if alg == "PS256" {
					cfg.CertificateThumbprint = thumb
				}
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if err := r.ParseForm(); err != nil {
						t.Error(err)
						return
					}
					if r.Method != "POST" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.Form.Get("grant_type") != "client_credentials" || r.Form.Get("client_id") != cfg.ClientID || r.Form.Get("scope") != cfg.Scope || r.Form.Get("client_assertion_type") != clientAssertionType || r.Form.Has("client_secret") {
						t.Error("incorrect token request")
					}
					parts := strings.Split(r.Form.Get("client_assertion"), ".")
					if len(parts) != 3 {
						t.Error("invalid assertion")
						return
					}
					decode := func(part string, out any) {
						raw, err := base64.RawURLEncoding.DecodeString(part)
						if err != nil {
							t.Error(err)
							return
						}
						if err := json.Unmarshal(raw, out); err != nil {
							t.Error(err)
						}
					}
					var header map[string]string
					var claims map[string]any
					decode(parts[0], &header)
					decode(parts[1], &claims)
					wantAlg := alg
					if wantAlg == "" {
						wantAlg = "RS256"
					}
					if header["alg"] != wantAlg || header["typ"] != "JWT" {
						t.Errorf("header=%v", header)
					}
					if claims["iss"] != cfg.ClientID || claims["sub"] != cfg.ClientID || claims["aud"] != func() string {
						if cfg.Audience != "" {
							return cfg.Audience
						}
						return cfg.TokenEndpoint
					}() || claims["iat"] != float64(now.Unix()) || claims["exp"] != float64(now.Add(cfg.AssertionTTL).Unix()) || claims["jti"] == "" || claims["jti"] == nil {
						t.Errorf("claims=%v", claims)
					}
					digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
					signature, err := base64.RawURLEncoding.DecodeString(parts[2])
					if err != nil {
						t.Error(err)
					}
					if alg == "PS256" {
						if header["x5t#S256"] != thumb || claims["nbf"] != float64(now.Unix()) {
							t.Errorf("certificate header/claims=%v/%v", header, claims)
						}
						err = rsa.VerifyPSS(&key.PublicKey, crypto.SHA256, digest[:], signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
					} else {
						if _, ok := header["x5t#S256"]; ok {
							t.Error("legacy certificate header")
						}
						if _, ok := claims["nbf"]; ok {
							t.Error("legacy nbf changed")
						}
						err = rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], signature)
					}
					if err != nil {
						t.Error(err)
					}
					_, _ = w.Write([]byte(`{"access_token":"token","expires_in":3600}`))
				}))
				defer server.Close()
				cfg.TokenEndpoint = server.URL
				minter, err := NewHTTPMinter(cfg, server.Client())
				if err != nil {
					t.Fatal(err)
				}
				defer minter.Close()
				minter.clock = func() time.Time { return now }
				token, err := minter.Mint(context.Background(), keyPEM)
				if err != nil || token.AccessToken != "token" {
					t.Fatalf("token=%v err=%v", token, err)
				}
			})
		}
	}
}

func TestCertificateConfiguration(t *testing.T) {
	thumb := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for _, tc := range []struct {
		alg, thumb string
		valid      bool
	}{
		{"", "", true}, {"RS256", "", true}, {"PS256", thumb, true},
		{"PS256", "", false}, {"ES256", thumb, false}, {"RS256", thumb, false}, {"", thumb, false},
		{"PS256", strings.Repeat("a", 64), false}, {"PS256", thumb + "=", false},
		{"PS256", strings.Repeat("!", 43), false}, {"PS256", thumb[:42] + "B", false},
	} {
		t.Run(tc.alg+"/"+tc.thumb, func(t *testing.T) {
			p := testProfile()
			p.Annotations[credentialAnnotation("access_token", "assertion_algorithm")] = tc.alg
			p.Annotations[credentialAnnotation("access_token", "certificate_thumbprint")] = tc.thumb
			contracts, rejected := ParseContracts(p)
			if (len(rejected) == 0) != tc.valid {
				t.Fatalf("rejected=%v", rejected)
			}
			cfg := Config{TokenEndpoint: "https://issuer.example/token", ClientID: "client", AssertionTTL: time.Minute, TokenTimeout: time.Second, AssertionAlgorithm: tc.alg, CertificateThumbprint: tc.thumb}
			m, err := NewHTTPMinter(cfg, nil)
			if (err == nil) != tc.valid {
				t.Fatalf("minter err=%v", err)
			}
			if m != nil {
				m.Close()
			}
			if tc.valid {
				reg := registrationFromContract(contracts[0], "vault")
				if reg.AssertionAlgorithm != tc.alg || reg.CertificateThumbprint != tc.thumb {
					t.Fatalf("registration=%+v", reg)
				}
				controller, err := NewController(nil, nil, &fakeControllerReader{}, nil, nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				minter, err := controller.minterFactory(contracts[0])
				if err != nil {
					t.Fatal(err)
				}
				httpMinter := minter.(*HTTPMinter)
				defer httpMinter.Close()
				if httpMinter.cfg.AssertionAlgorithm != tc.alg || httpMinter.cfg.CertificateThumbprint != tc.thumb {
					t.Fatal("minter factory lost certificate configuration")
				}

			}
		})
	}
}

func TestCertificateRotationResetsAttemptState(t *testing.T) {
	profile := testProfile()
	gateway := &fakeControllerGateway{providers: []*datamodel.Provider{testProvider("p1", "one")}, profile: profile}
	controller, err := NewController(nil, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gateway}}, &fakeControllerReader{values: []string{"key"}}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var seen []Contract
	controller.minterFactory = func(c Contract) (Minter, error) {
		seen = append(seen, c)
		return labeledMinter{label: c.CertificateThumbprint}, nil
	}
	ctx := context.Background()
	controller.reconcileWorkspace(ctx, controller.workspaces[0])
	for _, thumb := range []string{base64.RawURLEncoding.EncodeToString(make([]byte, 32)), base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))} {
		var old *instance
		for _, inst := range controller.instances {
			old = inst
			inst.retryAt = time.Now().Add(time.Hour)
			inst.pendingPublish = true
		}
		if old == nil {
			t.Fatal("no discovered instance")
		}
		profile.Annotations[credentialAnnotation("access_token", "assertion_algorithm")] = "PS256"
		profile.Annotations[credentialAnnotation("access_token", "certificate_thumbprint")] = thumb
		controller.reconcileWorkspace(ctx, controller.workspaces[0])
		for _, inst := range controller.instances {
			if inst == old || inst.contract.Fingerprint == old.contract.Fingerprint || !inst.retryAt.IsZero() || inst.pendingPublish {
				t.Fatal("old attempt state survived certificate configuration rotation")
			}
			if inst.registration.CertificateThumbprint != thumb {
				t.Fatal("registration lost thumbprint")
			}
		}
	}
	if len(seen) != 3 || seen[1].AssertionAlgorithm != "PS256" || seen[2].CertificateThumbprint == seen[1].CertificateThumbprint {
		t.Fatalf("minted contracts=%v", seen)
	}
}

func TestCertificateDiagnosticsRedactsInvalidConfiguration(t *testing.T) {
	for _, field := range []string{"assertion_algorithm", "certificate_thumbprint"} {
		t.Run(field, func(t *testing.T) {
			profile := testProfile()
			profile.Annotations[credentialAnnotation("access_token", "assertion_algorithm")] = "PS256"
			const sensitiveValue = "invalid-sensitive-config-canary"
			profile.Annotations[credentialAnnotation("access_token", field)] = sensitiveValue
			var logs bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&logs, nil))
			gateway := &fakeControllerGateway{providers: []*datamodel.Provider{testProvider("p1", "one")}, profile: profile}
			controller, err := NewController(nil, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gateway}}, &fakeControllerReader{}, nil, logger, nil)
			if err != nil {
				t.Fatal(err)
			}
			controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
			output := logs.String()
			if !strings.Contains(output, "profile_opt_in_invalid") || !strings.Contains(output, `"field":"`+field+`"`) {
				t.Fatal("missing safe certificate configuration diagnostic")
			}
			for _, value := range []string{sensitiveValue, profile.Annotations[credentialAnnotation("access_token", "private_key_ref")], profile.Annotations[credentialAnnotation("access_token", "access_token_ref")]} {
				if strings.Contains(output, value) {
					t.Fatal("configuration or reference leaked into diagnostic")
				}
			}
			if len(controller.instances) != 0 {
				t.Fatal("invalid certificate configuration installed")
			}
		})
	}
}
