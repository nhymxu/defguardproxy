package mfa

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/windtf/wireproxy"
)

var testPSK = base64.StdEncoding.EncodeToString(make([]byte, 32))

func totpTestCode(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	code, err := totpCode(secret, at)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func TestTOTPCodeKnownVector(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	got := totpTestCode(t, secret, time.Unix(59, 0))
	if got != "287082" {
		t.Fatalf("totp = %s, want 287082", got)
	}
	got = totpTestCode(t, "gezd gnbv gy3tqojq gezdgnbvgy3tqojq", time.Unix(59, 0))
	if got != "287082" {
		t.Fatalf("totp (messy secret) = %s, want 287082", got)
	}
	if _, err := decodeTOTPSecret("not!base32"); err == nil {
		t.Fatal("expected invalid TOTP secret to be rejected")
	}
}

func legacyEdge(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("bad request body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/api/v1/client-mfa/start":
			if body["location_id"] != float64(7) {
				t.Errorf("location_id = %v, want 7", body["location_id"])
			}
			if pub, _ := body["pubkey"].(string); len(pub) != 44 {
				t.Errorf("pubkey = %q, want 44-char base64", pub)
			}
			if body["method"] != float64(MfaMethodTOTP) {
				t.Errorf("method = %v, want TOTP(%d)", body["method"], MfaMethodTOTP)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "tok-1"})
		case "/api/v1/mfa-flow/start":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("Not found"))
		case "/api/v1/client-mfa/finish":
			expect := totpTestCode(t, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", time.Unix(59, 0))
			if body["token"] != "tok-1" || body["code"] != expect {
				t.Errorf("finish = %v, want token tok-1 code %s", body, expect)
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte("invalid code"))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"preshared_key": testPSK})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func testWireProxyConf(t *testing.T) *wireproxy.Configuration {
	t.Helper()
	privHex, err := EncodeBase64ToHex("LAr1aNSNF9d0MjwUgAVC4020T0N/E5NUtqVv5EnsSz0=")
	if err != nil {
		t.Fatal(err)
	}
	pubHex, err := EncodeBase64ToHex("e8LKAc+f9xEzq9Ar7+MfKRrs+gZ/4yzvpRJLRJ/VJ1w=")
	if err != nil {
		t.Fatal(err)
	}
	return &wireproxy.Configuration{
		Device: &wireproxy.DeviceConfig{
			SecretKey: privHex,
			Peers:     []wireproxy.PeerConfig{{PublicKey: pubHex}},
		},
	}
}

func testMFAConfig(url string) *Config {
	return &Config{
		URL:        url,
		LocationID: 7,
		Method:     MfaMethodTOTP,
		Contract:   "auto",
		TotpSecret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
	}
}

func TestLegacyExchangeAutoFallback(t *testing.T) {
	edge := legacyEdge(t)
	defer edge.Close()

	conf := testWireProxyConf(t)
	opts := Options{Now: func() time.Time { return time.Unix(59, 0) }}
	if _, err := Apply(testMFAConfig(edge.URL), conf, opts); err != nil {
		t.Fatal(err)
	}
	wantHex, _ := EncodeBase64ToHex(testPSK)
	if conf.Device.Peers[0].PreSharedKey != wantHex {
		t.Fatalf("peer preshared_key = %s, want %s", conf.Device.Peers[0].PreSharedKey, wantHex)
	}
}

func multiStepEdge(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch r.URL.Path {
		case "/api/v1/mfa-flow/start":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"accepted": map[string]any{
					"token":      "flow-tok",
					"first_step": map[string]any{"step_attempt_id": "attempt-1"},
				},
			})
		case "/api/v1/mfa-flow/step-finish":
			if body["step_attempt_id"] == "attempt-1" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"result": map[string]any{"outcome": map[string]any{"Advanced": map[string]any{"next_step": float64(1)}}},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"result": map[string]any{"outcome": map[string]any{"Completed": map[string]any{"preshared_key": testPSK}}},
			})
		case "/api/v1/mfa-flow/step-start":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"started": map[string]any{"step_attempt_id": "attempt-2"},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func TestMultiStepExchange(t *testing.T) {
	edge := multiStepEdge(t)
	defer edge.Close()

	conf := testWireProxyConf(t)
	cfg := testMFAConfig(edge.URL)
	cfg.Contract = "multistep"
	cfg.Methods = []int{MfaMethodTOTP, MfaMethodEmail}
	codes := []string{"111111", "222222"}
	i := 0
	opts := Options{CodeFunc: func(method int) (string, error) {
		code := codes[i]
		i++
		return code, nil
	}}
	if _, err := Apply(cfg, conf, opts); err != nil {
		t.Fatal(err)
	}
	wantHex, _ := EncodeBase64ToHex(testPSK)
	if conf.Device.Peers[0].PreSharedKey != wantHex {
		t.Fatalf("peer preshared_key = %s, want %s", conf.Device.Peers[0].PreSharedKey, wantHex)
	}
	if i != 2 {
		t.Fatalf("code provider called %d times, want 2", i)
	}
}

func TestInteractivePrompt(t *testing.T) {
	edge := legacyEdge(t)
	defer edge.Close()

	conf := testWireProxyConf(t)
	cfg := testMFAConfig(edge.URL)
	cfg.Contract = "legacy"
	cfg.TotpSecret = ""
	opts := Options{
		Now:       func() time.Time { return time.Unix(59, 0) },
		PromptIn:  strings.NewReader(totpTestCode(t, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", time.Unix(59, 0)) + "\n"),
		PromptOut: ioDiscard{},
	}
	if _, err := Apply(cfg, conf, opts); err != nil {
		t.Fatal(err)
	}
}

type ioDiscard struct{}

func (ioDiscard) Write(p []byte) (int, error) { return len(p), nil }

func TestParseMethodsAndValidation(t *testing.T) {
	methods, err := ParseMethods("TOTP, email")
	if err != nil {
		t.Fatal(err)
	}
	if len(methods) != 2 || methods[0] != MfaMethodTOTP || methods[1] != MfaMethodEmail {
		t.Fatalf("methods = %v, want [%d %d]", methods, MfaMethodTOTP, MfaMethodEmail)
	}
	if _, err := ParseMethod("FIDO2"); err == nil {
		t.Fatal("expected unsupported method to fail")
	}

	privHex, _ := EncodeBase64ToHex("LAr1aNSNF9d0MjwUgAVC4020T0N/E5NUtqVv5EnsSz0=")
	for name, cfg := range map[string]*Config{
		"missing url":      {LocationID: 1},
		"missing location": {URL: "https://vpn.example.com"},
		"bad totp secret":  {URL: "https://vpn.example.com", LocationID: 1, TotpSecret: "not!base32"},
		"negative reauth":  {URL: "https://vpn.example.com", LocationID: 1, ReauthInterval: -1},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewSession(cfg, privHex, Options{}); err == nil {
				t.Fatalf("expected %s to fail", name)
			}
		})
	}
}
