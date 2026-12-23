package profile

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSaveAndLoadProfile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "profile.json")

	want := &Profile{
		EdgeURL:    "https://vpn.example.com",
		DeviceName: "dev-box",
		DeviceID:   7,
		PrivateKey: "privkey==",
		PublicKey:  "pubkey==",
		EnrolledAt: time.Date(2026, 12, 23, 8, 0, 0, 0, time.UTC),
		Locations: []Location{
			{
				ID:            2,
				Name:          "Prod",
				Address:       []string{"10.10.0.2/32"},
				GatewayPubKey: "gwkey==",
				Endpoint:      "gw.example.com:51820",
				MFAEnabled:    true,
			},
		},
	}

	if err := Save(path, want); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat failed: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("file permissions = %o, want 0600", perm)
	}

	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if got.EdgeURL != want.EdgeURL || got.DeviceID != want.DeviceID || len(got.Locations) != 1 {
		t.Fatalf("loaded profile mismatch: %+v", got)
	}

	loc, err := got.SelectLocation(0)
	if err != nil || loc.ID != 2 {
		t.Fatalf("SelectLocation(0) = %+v, %v", loc, err)
	}
	if _, err := got.SelectLocation(99); err == nil {
		t.Fatalf("expected error for missing location id")
	}
}
