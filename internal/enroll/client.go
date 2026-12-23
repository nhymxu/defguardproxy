package enroll

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"time"

	"github.com/nhymxu/defguardproxy/internal/profile"
	"golang.org/x/crypto/curve25519"
)

// Options configures a DefGuard user-device enrollment request.
type Options struct {
	URL         string
	Token       string
	DeviceName  string
	InsecureTLS bool
	HTTPClient  *http.Client
	Now         func() time.Time
}

// Client performs the DefGuard enrollment HTTP exchange.
type Client struct {
	baseURL    string
	httpClient *http.Client
	now        func() time.Time
}

// NewClient creates a new enrollment client with a cookie jar so session cookies
// issued by /api/v1/enrollment/start are automatically forwarded to create_device.
func NewClient(opts Options) (*Client, error) {
	baseURL := strings.TrimSuffix(strings.TrimSpace(opts.URL), "/")
	if baseURL == "" {
		return nil, errors.New("enrollment URL is required")
	}
	if !strings.HasPrefix(baseURL, "https://") && !strings.HasPrefix(baseURL, "http://") {
		return nil, errors.New("enrollment URL must start with https:// or http://")
	}
	hc := opts.HTTPClient
	if hc == nil {
		jar, err := cookiejar.New(nil)
		if err != nil {
			return nil, fmt.Errorf("create cookie jar: %w", err)
		}
		hc = &http.Client{
			Timeout: 30 * time.Second,
			Jar:     jar,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: opts.InsecureTLS}, //nolint:gosec // opt-in via flag
			},
		}
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &Client{
		baseURL:    baseURL,
		httpClient: hc,
		now:        now,
	}, nil
}

// GenerateKeyPair returns a base64-encoded Curve25519 private/public keypair
// suitable for WireGuard.
func GenerateKeyPair() (privB64, pubB64 string, err error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return "", "", fmt.Errorf("generate private key: %w", err)
	}
	// Standard Curve25519 clamping for WireGuard keys.
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64

	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return "", "", fmt.Errorf("derive public key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub), nil
}

// Enroll executes the DefGuard user-device enrollment flow:
//  1. POST /api/v1/enrollment/start with {"token": ...}
//  2. Generate a local WireGuard Curve25519 keypair
//  3. POST /api/v1/enrollment/create_device with device name & public key
func (c *Client) Enroll(token, deviceName string) (*profile.Profile, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, errors.New("enrollment token is required")
	}
	deviceName = strings.TrimSpace(deviceName)
	if deviceName == "" {
		return nil, errors.New("device name is required")
	}

	// Step 1: Start enrollment session.
	startData, err := c.postJSON("/api/v1/enrollment/start", map[string]any{
		"token": token,
	}, "")
	if err != nil {
		return nil, fmt.Errorf("enrollment start: %w", err)
	}
	bearer := extractSessionToken(startData)

	// Step 2: Generate WireGuard keypair locally (private key never leaves host).
	privB64, pubB64, err := GenerateKeyPair()
	if err != nil {
		return nil, err
	}

	// Step 3: Register the device and fetch assigned WireGuard config(s).
	createData, err := c.postJSON("/api/v1/enrollment/create_device", map[string]any{
		"name":   deviceName,
		"pubkey": pubB64,
		"token":  token,
	}, bearer)
	if err != nil {
		return nil, fmt.Errorf("enrollment create_device: %w", err)
	}

	p, err := parseCreateDeviceResponse(c.baseURL, deviceName, privB64, pubB64, createData, c.now())
	if err != nil {
		return nil, fmt.Errorf("enrollment create_device: %w", err)
	}
	return p, nil
}

type httpError struct {
	Status int
	Body   string
}

func (e *httpError) Error() string {
	body := strings.TrimSpace(e.Body)
	if body == "" {
		return fmt.Sprintf("HTTP %d", e.Status)
	}
	return fmt.Sprintf("HTTP %d: %s", e.Status, body)
}

func (c *Client) postJSON(path string, body any, bearer string) ([]byte, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, c.baseURL+path, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "defguardproxy")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &httpError{Status: resp.StatusCode, Body: string(data)}
	}
	return data, nil
}

func extractSessionToken(data []byte) string {
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return ""
	}
	for _, k := range []string{"session_token", "access_token", "jwt", "token"} {
		if v, ok := raw[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

type rawCreateDeviceResponse struct {
	DeviceID  int64         `json:"device_id"`
	ID        int64         `json:"id"`
	EdgeURL   string        `json:"edge_url"`
	Locations []rawLocation `json:"locations"`
	Networks  []rawLocation `json:"networks"`
	Configs   []rawLocation `json:"configs"`
	Device    *struct {
		ID int64 `json:"id"`
	} `json:"device"`
}

type rawLocation struct {
	ID            int64  `json:"id"`
	LocationID    int64  `json:"location_id"`
	NetworkID     int64  `json:"network_id"`
	Name          string `json:"name"`
	Address       any    `json:"address"`
	AssignedIP    any    `json:"assigned_ip"`
	GatewayPubKey string `json:"gateway_pubkey"`
	PubKey        string `json:"pubkey"`
	PublicKey     string `json:"public_key"`
	Endpoint      string `json:"endpoint"`
	AllowedIPs    any    `json:"allowed_ips"`
	DNS           any    `json:"dns"`
	MTU           int    `json:"mtu"`
	MFAEnabled    bool   `json:"mfa_enabled"`
}

func parseCreateDeviceResponse(baseURL, deviceName, privB64, pubB64 string, data []byte, now time.Time) (*profile.Profile, error) {
	var raw rawCreateDeviceResponse
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("invalid JSON response: %w", err)
	}

	deviceID := raw.DeviceID
	if deviceID == 0 {
		deviceID = raw.ID
	}
	if deviceID == 0 && raw.Device != nil {
		deviceID = raw.Device.ID
	}

	edgeURL := strings.TrimSuffix(strings.TrimSpace(raw.EdgeURL), "/")
	if edgeURL == "" {
		edgeURL = baseURL
	}

	rawLocs := raw.Locations
	if len(rawLocs) == 0 {
		rawLocs = raw.Networks
	}
	if len(rawLocs) == 0 {
		rawLocs = raw.Configs
	}

	locs := make([]profile.Location, 0, len(rawLocs))
	for _, rl := range rawLocs {
		id := rl.ID
		if id == 0 {
			id = rl.LocationID
		}
		if id == 0 {
			id = rl.NetworkID
		}
		gwKey := rl.GatewayPubKey
		if gwKey == "" {
			gwKey = rl.PubKey
		}
		if gwKey == "" {
			gwKey = rl.PublicKey
		}
		addr := toStringSlice(rl.Address)
		if len(addr) == 0 {
			addr = toStringSlice(rl.AssignedIP)
		}
		locs = append(locs, profile.Location{
			ID:            id,
			Name:          rl.Name,
			Address:       addr,
			GatewayPubKey: gwKey,
			Endpoint:      rl.Endpoint,
			AllowedIPs:    toStringSlice(rl.AllowedIPs),
			DNS:           toStringSlice(rl.DNS),
			MTU:           rl.MTU,
			MFAEnabled:    rl.MFAEnabled,
		})
	}

	return &profile.Profile{
		EdgeURL:    edgeURL,
		DeviceName: deviceName,
		DeviceID:   deviceID,
		PrivateKey: privB64,
		PublicKey:  pubB64,
		EnrolledAt: now.UTC(),
		Locations:  locs,
		MFAContract: "auto",
	}, nil
}

func toStringSlice(v any) []string {
	switch val := v.(type) {
	case string:
		parts := strings.Split(val, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if s := strings.TrimSpace(p); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []any:
		out := make([]string, 0, len(val))
		for _, item := range val {
			if s, ok := item.(string); ok {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					out = append(out, trimmed)
				}
			}
		}
		return out
	default:
		return nil
	}
}
