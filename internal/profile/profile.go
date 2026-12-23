package profile

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// DefaultPath returns the default profile path (~/.config/defguardproxy/profile.json).
func DefaultPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".config", "defguardproxy", "profile.json"), nil
}

// Location holds the WireGuard parameters for a single DefGuard location/network.
type Location struct {
	ID            int64    `json:"id"`
	Name          string   `json:"name,omitempty"`
	Address       []string `json:"address"`
	GatewayPubKey string   `json:"gateway_pubkey"`
	Endpoint      string   `json:"endpoint"`
	AllowedIPs    []string `json:"allowed_ips,omitempty"`
	DNS           []string `json:"dns,omitempty"`
	MTU           int      `json:"mtu,omitempty"`
	MFAEnabled    bool     `json:"mfa_enabled,omitempty"`
}

// Profile stores the enrolled device identity and DefGuard location configs.
type Profile struct {
	EdgeURL    string     `json:"edge_url"`
	DeviceName string     `json:"device_name"`
	DeviceID   int64      `json:"device_id,omitempty"`
	PrivateKey string     `json:"private_key"` // base64-encoded Curve25519 private key
	PublicKey  string     `json:"public_key"`  // base64-encoded Curve25519 public key
	EnrolledAt time.Time  `json:"enrolled_at"`
	Locations  []Location `json:"locations"`

	// Optional MFA settings for headless runtime.
	MFAMethod      string `json:"mfa_method,omitempty"`      // TOTP or EMAIL
	MFAMethods     string `json:"mfa_methods,omitempty"`     // comma-separated for multi-step
	MFAContract    string `json:"mfa_contract,omitempty"`    // auto | legacy | multistep
	TOTPSecretEnv  string `json:"totp_secret_env,omitempty"` // env var name holding base32 TOTP secret
	ReauthInterval int    `json:"reauth_interval,omitempty"` // seconds; 0 disables periodic re-auth
	InsecureTLS    bool   `json:"insecure_tls,omitempty"`
}

// SelectLocation finds a location by ID (or returns the first location when id == 0).
func (p *Profile) SelectLocation(id int64) (*Location, error) {
	if len(p.Locations) == 0 {
		return nil, errors.New("profile has no enrolled locations")
	}
	if id == 0 {
		return &p.Locations[0], nil
	}
	for i := range p.Locations {
		if p.Locations[i].ID == id {
			return &p.Locations[i], nil
		}
	}
	return nil, fmt.Errorf("location id %d not found in profile", id)
}

// Save writes the profile atomically with 0600 permissions.
func Save(path string, p *Profile) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create profile dir: %w", err)
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal profile: %w", err)
	}
	data = append(data, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write temp profile: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("commit profile: %w", err)
	}
	return nil
}

// Load reads and parses a profile file from disk.
func Load(path string) (*Profile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read profile: %w", err)
	}
	var p Profile
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("parse profile: %w", err)
	}
	if p.EdgeURL == "" {
		return nil, errors.New("profile is missing edge_url")
	}
	if p.PrivateKey == "" {
		return nil, errors.New("profile is missing private_key")
	}
	return &p, nil
}
