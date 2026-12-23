package enroll

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestGenerateKeyPair(t *testing.T) {
	privB64, pubB64, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	priv, err := base64.StdEncoding.DecodeString(privB64)
	if err != nil || len(priv) != 32 {
		t.Fatalf("invalid private key length: len=%d err=%v", len(priv), err)
	}
	pub, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(pub) != 32 {
		t.Fatalf("invalid public key length: len=%d err=%v", len(pub), err)
	}
}

func TestEnrollFlow(t *testing.T) {
	var gotStartToken string
	var gotCreateAuth string
	var gotDeviceName string
	var gotPubKey string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/enrollment/start":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode start body: %v", err)
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			gotStartToken, _ = body["token"].(string)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session_token": "sess-123",
			})
		case "/api/v1/enrollment/create_device":
			gotCreateAuth = r.Header.Get("Authorization")
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode create_device body: %v", err)
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			gotDeviceName, _ = body["name"].(string)
			gotPubKey, _ = body["pubkey"].(string)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_id": 42,
				"locations": []map[string]any{
					{
						"id":             1,
						"name":           "Office",
						"address":        "10.200.200.5/32",
						"gateway_pubkey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
						"endpoint":       "vpn.example.com:51820",
						"allowed_ips":    []string{"10.200.0.0/16"},
						"dns":            []string{"10.200.0.1"},
						"mfa_enabled":    true,
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	fixedNow := time.Date(2026, 12, 23, 8, 0, 0, 0, time.UTC)
	client, err := NewClient(Options{
		URL: srv.URL,
		Now: func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	p, err := client.Enroll("tok-abc", "my-laptop")
	if err != nil {
		t.Fatalf("Enroll failed: %v", err)
	}

	if gotStartToken != "tok-abc" {
		t.Fatalf("start token = %q, want tok-abc", gotStartToken)
	}
	if gotCreateAuth != "Bearer sess-123" {
		t.Fatalf("create_device Authorization = %q, want Bearer sess-123", gotCreateAuth)
	}
	if gotDeviceName != "my-laptop" {
		t.Fatalf("device name = %q, want my-laptop", gotDeviceName)
	}
	if gotPubKey == "" || gotPubKey != p.PublicKey {
		t.Fatalf("pubkey mismatch: sent %q, saved %q", gotPubKey, p.PublicKey)
	}
	if p.DeviceID != 42 {
		t.Fatalf("device id = %d, want 42", p.DeviceID)
	}
	if len(p.Locations) != 1 || p.Locations[0].ID != 1 || !p.Locations[0].MFAEnabled {
		t.Fatalf("unexpected locations: %+v", p.Locations)
	}
	if p.MFAContract != "auto" {
		t.Fatalf("mfa contract = %q, want auto", p.MFAContract)
	}
}
