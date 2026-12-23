package mfa

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/windtf/wireproxy"
	"golang.org/x/crypto/curve25519"
)

// DefGuard MFA method values, mirroring defguard.client_types.MfaMethod.
const (
	MfaMethodTOTP  = 0
	MfaMethodEmail = 1
)

// Config describes a DefGuard (Edge) MFA exchange.
//
// Supported flows are the code-based ones (TOTP and email), using either the
// legacy single-step contract (/api/v1/client-mfa/*, frozen for deployed
// clients) or the multi-step contract (/api/v1/mfa-flow/*, DefGuard >= 2.2).
// OIDC, FIDO2, biometric and mobile-approve flows need a browser/security
// key/phone and are intentionally not supported.
type Config struct {
	URL                string
	LocationID         int64
	Method             int
	Methods            []int
	Contract           string // "auto" (default), "legacy", or "multistep"
	TotpSecret         string
	Code               string
	InsecureSkipVerify bool
	ReauthInterval     int // seconds; 0 disables periodic re-authentication
}

// Options overrides runtime behaviour of the MFA exchange.
type Options struct {
	HTTPClient *http.Client
	Now        func() time.Time
	CodeFunc   func(method int) (string, error)
	PromptIn   io.Reader // default os.Stdin
	PromptOut  io.Writer // default os.Stderr
}

// Session carries the state of one MFA configuration across the initial
// exchange and any periodic re-authentications.
type Session struct {
	cfg     *Config
	opts    Options
	pubkey  string // base64 Curve25519 public key of [Interface] PrivateKey
	prompt  *bufio.Reader
	promptM sync.Mutex
}

// ParseMethod maps a config method name to its MfaMethod value.
func ParseMethod(name string) (int, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "totp":
		return MfaMethodTOTP, nil
	case "email", "mail":
		return MfaMethodEmail, nil
	default:
		return 0, errors.New("unsupported DefGuard MFA method `" + name + "` (supported: TOTP, EMAIL)")
	}
}

// ParseMethods parses a comma-separated list of MFA method names.
func ParseMethods(raw string) ([]int, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var out []int
	for _, name := range strings.Split(raw, ",") {
		m, err := ParseMethod(name)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

// NewSession validates the WireGuard private key and initializes an MFA session.
func NewSession(cfg *Config, secretKeyHex string, opts Options) (*Session, error) {
	if cfg == nil {
		return nil, errors.New("defguard: nil MFA config")
	}
	if strings.TrimSpace(cfg.URL) == "" {
		return nil, errors.New("defguard: URL should not be empty")
	}
	if !strings.HasPrefix(cfg.URL, "https://") && !strings.HasPrefix(cfg.URL, "http://") {
		return nil, errors.New("defguard: URL should start with https:// or http://")
	}
	if cfg.LocationID <= 0 {
		return nil, errors.New("defguard: LocationID should be greater than zero")
	}
	if cfg.ReauthInterval < 0 {
		return nil, errors.New("defguard: ReauthInterval should not be negative")
	}
	if cfg.TotpSecret != "" {
		if _, err := decodeTOTPSecret(cfg.TotpSecret); err != nil {
			return nil, fmt.Errorf("defguard: %w", err)
		}
	}
	priv, err := hex.DecodeString(secretKeyHex)
	if err != nil || len(priv) != 32 {
		return nil, errors.New("defguard: interface private key must be 32 bytes")
	}
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return nil, fmt.Errorf("defguard: deriving public key: %w", err)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.PromptIn == nil {
		opts.PromptIn = os.Stdin
	}
	if opts.PromptOut == nil {
		opts.PromptOut = os.Stderr
	}
	return &Session{
		cfg:    cfg,
		opts:   opts,
		pubkey: base64.StdEncoding.EncodeToString(pub),
	}, nil
}

func (s *Session) httpClient() *http.Client {
	if s.opts.HTTPClient != nil {
		return s.opts.HTTPClient
	}
	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: s.cfg.InsecureSkipVerify}}, //nolint:gosec // opt-in via config
	}
}

func (s *Session) url(path string) string {
	return strings.TrimSuffix(s.cfg.URL, "/") + path
}

func mfaMethodName(method int) string {
	switch method {
	case MfaMethodTOTP:
		return "TOTP"
	case MfaMethodEmail:
		return "email"
	default:
		return strconv.Itoa(method)
	}
}

func (s *Session) codeForMethod(method int) (string, error) {
	if s.opts.CodeFunc != nil {
		return s.opts.CodeFunc(method)
	}
	if method == MfaMethodTOTP && s.cfg.TotpSecret != "" {
		return totpCode(s.cfg.TotpSecret, s.opts.Now())
	}
	if s.cfg.Code != "" {
		return s.cfg.Code, nil
	}
	s.promptM.Lock()
	defer s.promptM.Unlock()
	if s.prompt == nil {
		s.prompt = bufio.NewReader(s.opts.PromptIn)
	}
	fmt.Fprintf(s.opts.PromptOut, "DefGuard %s MFA code: ", mfaMethodName(method))
	line, err := s.prompt.ReadString('\n')
	code := strings.TrimSpace(line)
	if code == "" && err != nil {
		return "", fmt.Errorf("defguard: reading %s MFA code: %w", mfaMethodName(method), err)
	}
	return code, nil
}

func (s *Session) attempts(method int) int {
	if s.opts.CodeFunc != nil {
		return 3
	}
	if method == MfaMethodTOTP && s.cfg.TotpSecret != "" {
		return 1
	}
	if s.cfg.Code != "" {
		return 1
	}
	return 3
}

type httpError struct {
	Status int
	Body   string
}

func (e *httpError) Error() string {
	body := strings.TrimSpace(e.Body)
	if body == "" {
		return fmt.Sprintf("defguard edge: HTTP %d", e.Status)
	}
	return fmt.Sprintf("defguard edge: HTTP %d: %s", e.Status, body)
}

func (s *Session) postJSON(path string, body any) (int, []byte, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequest(http.MethodPost, s.url(path), bytes.NewReader(payload))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "defguardproxy")
	resp, err := s.httpClient().Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("defguard edge %s: %w", path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, data, &httpError{Status: resp.StatusCode, Body: string(data)}
	}
	return resp.StatusCode, data, nil
}

// exchange runs one full MFA flow and returns the issued pre-shared key (base64).
func (s *Session) exchange() (string, error) {
	switch strings.ToLower(strings.TrimSpace(s.cfg.Contract)) {
	case "legacy":
		return s.exchangeLegacy()
	case "multistep", "multi-step":
		return s.exchangeMultiStep()
	default: // auto: multi-step, falling back to legacy when Edge lacks the routes (404)
		psk, err := s.exchangeMultiStep()
		if err == nil {
			return psk, nil
		}
		var herr *httpError
		if errors.As(err, &herr) && herr.Status == http.StatusNotFound {
			log.Printf("defguard: edge has no multi-step MFA endpoint, falling back to legacy client-mfa\n")
			return s.exchangeLegacy()
		}
		return "", err
	}
}

func (s *Session) exchangeLegacy() (string, error) {
	method := s.cfg.Method
	if len(s.cfg.Methods) > 0 {
		method = s.cfg.Methods[0]
	}
	_, data, err := s.postJSON("/api/v1/client-mfa/start", map[string]any{
		"location_id": s.cfg.LocationID,
		"pubkey":      s.pubkey,
		"method":      method,
	})
	if err != nil {
		return "", fmt.Errorf("defguard MFA start: %w", err)
	}
	var start struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(data, &start); err != nil || start.Token == "" {
		return "", fmt.Errorf("defguard MFA start: invalid response %q", strings.TrimSpace(string(data)))
	}

	var lastErr error
	for i := 0; i < s.attempts(method); i++ {
		code, err := s.codeForMethod(method)
		if err != nil {
			return "", err
		}
		_, data, err = s.postJSON("/api/v1/client-mfa/finish", map[string]any{
			"token": start.Token,
			"code":  code,
		})
		if err != nil {
			lastErr = err
			continue
		}
		var finish struct {
			PresharedKey string `json:"preshared_key"`
		}
		if err := json.Unmarshal(data, &finish); err != nil {
			return "", fmt.Errorf("defguard MFA finish: invalid response %q", strings.TrimSpace(string(data)))
		}
		return validatePSK(finish.PresharedKey)
	}
	return "", fmt.Errorf("defguard MFA finish: %w", lastErr)
}

type stepOutcome struct {
	Kind         string // "advanced", "completed" or "awaiting_external"
	PresharedKey string
	NextStep     int
}

func decodeStepResult(data []byte) (stepOutcome, error) {
	var raw any
	if err := json.Unmarshal(data, &raw); err != nil {
		return stepOutcome{}, err
	}
	outcome, ok := findOutcome(raw)
	if !ok {
		return stepOutcome{}, fmt.Errorf("no outcome in response %s", strings.TrimSpace(string(data)))
	}
	kind := strings.ToLower(outcome.kind)
	switch {
	case strings.Contains(kind, "complet"):
		return stepOutcome{Kind: "completed", PresharedKey: outcome.psk}, nil
	case strings.Contains(kind, "await"):
		return stepOutcome{Kind: "awaiting_external"}, nil
	case strings.Contains(kind, "advanc"):
		return stepOutcome{Kind: "advanced", NextStep: outcome.nextStep}, nil
	default:
		return stepOutcome{}, fmt.Errorf("unknown outcome %q in response %s", outcome.kind, strings.TrimSpace(string(data)))
	}
}

type outcomeFields struct {
	kind     string
	psk      string
	nextStep int
}

func findOutcome(v any) (outcomeFields, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return outcomeFields{}, false
	}
	for key, val := range m {
		lk := strings.ToLower(key)
		if lk == "preshared_key" {
			if s, ok := val.(string); ok {
				return outcomeFields{kind: "completed", psk: s}, true
			}
		}
		if lk == "next_step" {
			if f, ok := val.(float64); ok {
				return outcomeFields{kind: "advanced", nextStep: int(f)}, true
			}
		}
		if lk == "completed" || lk == "advanced" || lk == "awaiting_external" || lk == "awaitingexternal" {
			of := outcomeFields{kind: key}
			if sub, ok := val.(map[string]any); ok {
				for sk, sv := range sub {
					switch strings.ToLower(sk) {
					case "preshared_key":
						of.psk, _ = sv.(string)
					case "next_step":
						if f, ok := sv.(float64); ok {
							of.nextStep = int(f)
						}
					}
				}
			}
			return of, true
		}
		if sub, ok := findOutcome(val); ok {
			return sub, true
		}
	}
	return outcomeFields{}, false
}

func (s *Session) exchangeMultiStep() (string, error) {
	methods := s.cfg.Methods
	if len(methods) == 0 {
		methods = []int{s.cfg.Method}
	}
	_, data, err := s.postJSON("/api/v1/mfa-flow/start", map[string]any{
		"location_id":      s.cfg.LocationID,
		"pubkey":           s.pubkey,
		"selected_methods": methods,
	})
	if err != nil {
		return "", fmt.Errorf("defguard MFA flow start: %w", err)
	}
	token, stepAttemptID, err := parseFlowStart(data)
	if err != nil {
		return "", fmt.Errorf("defguard MFA flow start: %w", err)
	}

	for step := 0; ; step++ {
		method := methods[len(methods)-1]
		if step < len(methods) {
			method = methods[step]
		}
		attempts := s.attempts(method)
		var outcome stepOutcome
		for i := 0; i < attempts; i++ {
			code, err := s.codeForMethod(method)
			if err != nil {
				return "", err
			}
			_, data, err = s.postJSON("/api/v1/mfa-flow/step-finish", map[string]any{
				"token":           token,
				"step_attempt_id": stepAttemptID,
				"submission":      map[string]any{"code": map[string]any{"code": code}},
			})
			if err != nil {
				continue
			}
			outcome, err = decodeStepResult(data)
			if err != nil {
				return "", fmt.Errorf("defguard MFA step finish: %w", err)
			}
			break
		}
		if outcome.Kind == "" {
			return "", fmt.Errorf("defguard MFA step %d: verification failed", step+1)
		}
		switch outcome.Kind {
		case "completed":
			return validatePSK(outcome.PresharedKey)
		case "awaiting_external":
			return "", errors.New("defguard MFA: server is waiting for an external factor (OIDC/mobile approval), which defguardproxy cannot complete; use a TOTP/email step or the DefGuard client")
		case "advanced":
			nextMethod := methods[len(methods)-1]
			if outcome.NextStep < len(methods) {
				nextMethod = methods[outcome.NextStep]
			}
			_, data, err := s.postJSON("/api/v1/mfa-flow/step-start", map[string]any{
				"token":  token,
				"method": nextMethod,
			})
			if err != nil {
				return "", fmt.Errorf("defguard MFA step start: %w", err)
			}
			_, stepAttemptID, err = parseFlowStart(data)
			if err != nil || stepAttemptID == "" {
				stepAttemptID = extractStepAttemptID(data)
				if stepAttemptID == "" {
					return "", fmt.Errorf("defguard MFA step start: no step_attempt_id in %q", strings.TrimSpace(string(data)))
				}
			}
		}
	}
}

func parseFlowStart(data []byte) (token, stepAttemptID string, err error) {
	if strings.Contains(strings.ToLower(string(data)), `"rejected"`) {
		return "", "", fmt.Errorf("server rejected the MFA method plan: %s", strings.TrimSpace(string(data)))
	}
	var accepted struct {
		Accepted struct {
			Token     string `json:"token"`
			FirstStep struct {
				StepAttemptID string `json:"step_attempt_id"`
			} `json:"first_step"`
		} `json:"accepted"`
	}
	if err := json.Unmarshal(data, &accepted); err == nil && accepted.Accepted.Token != "" {
		return accepted.Accepted.Token, accepted.Accepted.FirstStep.StepAttemptID, nil
	}
	token = extractStringField(data, "token")
	return token, extractStepAttemptID(data), nil
}

func extractStepAttemptID(data []byte) string { return extractStringField(data, "step_attempt_id") }

func extractStringField(data []byte, field string) string {
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		return ""
	}
	var walk func(any) string
	walk = func(x any) string {
		if m, ok := x.(map[string]any); ok {
			for k, val := range m {
				if strings.EqualFold(k, field) {
					if s, ok := val.(string); ok {
						return s
					}
				}
				if s := walk(val); s != "" {
					return s
				}
			}
		}
		return ""
	}
	return walk(v)
}

func validatePSK(psk string) (string, error) {
	if psk == "" {
		return "", errors.New("defguard MFA: server returned an empty preshared key")
	}
	decoded, err := base64.StdEncoding.DecodeString(psk)
	if err != nil || len(decoded) != 32 {
		return "", fmt.Errorf("defguard MFA: invalid preshared key %q", psk)
	}
	return psk, nil
}

// EncodeBase64ToHex converts a base64 WireGuard key into its lowercase hex representation.
func EncodeBase64ToHex(b64 string) (string, error) {
	decoded, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", fmt.Errorf("invalid base64 key: %w", err)
	}
	return hex.EncodeToString(decoded), nil
}

// Apply runs the MFA exchange described by cfg and installs the issued PSK on
// the first peer of conf. It must be called before wireproxy.StartWireguard.
// Returns the active Session for optional periodic re-authentication.
func Apply(cfg *Config, conf *wireproxy.Configuration, opts Options) (*Session, error) {
	if cfg == nil {
		return nil, nil
	}
	if conf.Device == nil || len(conf.Device.Peers) == 0 {
		return nil, errors.New("defguard: no [Peer] configured to apply the issued preshared key to")
	}
	session, err := NewSession(cfg, conf.Device.SecretKey, opts)
	if err != nil {
		return nil, err
	}
	psk, err := session.exchange()
	if err != nil {
		return nil, err
	}
	hexKey, err := EncodeBase64ToHex(psk)
	if err != nil {
		return nil, fmt.Errorf("defguard: %w", err)
	}
	conf.Device.Peers[0].PreSharedKey = hexKey
	log.Printf("defguard: MFA exchange succeeded, installed issued preshared key on first peer\n")
	return session, nil
}

// StartReauth periodically re-runs the MFA exchange and hot-swaps the peer
// preshared key on the running device. No-op unless ReauthInterval > 0.
func (s *Session) StartReauth(tun *wireproxy.VirtualTun, peerPublicKey string) {
	if s == nil || s.cfg == nil || s.cfg.ReauthInterval <= 0 {
		return
	}
	go func() {
		ticker := time.NewTicker(time.Duration(s.cfg.ReauthInterval) * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			psk, err := s.exchange()
			if err != nil {
				log.Printf("defguard: re-authentication failed: %v\n", err)
				continue
			}
			hexKey, err := EncodeBase64ToHex(psk)
			if err != nil {
				log.Printf("defguard: re-authentication produced invalid key: %v\n", err)
				continue
			}
			req := fmt.Sprintf("public_key=%s\npreshared_key=%s\n", peerPublicKey, hexKey)
			if err := tun.Dev.IpcSet(req); err != nil {
				log.Printf("defguard: installing re-authenticated preshared key failed: %v\n", err)
				continue
			}
			log.Printf("defguard: re-authenticated, installed fresh preshared key\n")
		}
	}()
}

// decodeTOTPSecret decodes a base32 TOTP secret, tolerating spaces,
// lowercase and missing padding.
func decodeTOTPSecret(secret string) ([]byte, error) {
	s := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	if s == "" {
		return nil, errors.New("empty TOTP secret")
	}
	if m := len(s) % 8; m != 0 {
		s += strings.Repeat("=", 8-m)
	}
	key, err := base32.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("invalid TOTP secret: %w", err)
	}
	return key, nil
}

// totpCode computes the 6-digit RFC 6238 TOTP (SHA-1, 30s period) for t.
func totpCode(secret string, t time.Time) (string, error) {
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return "", err
	}
	return totpCodeBytes(key, t), nil
}

func totpCodeBytes(key []byte, t time.Time) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(t.Unix())/30)
	mac := hmac.New(sha1.New, key)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset])&0x7f)<<24 | (uint32(sum[offset+1])&0xff)<<16 |
		(uint32(sum[offset+2])&0xff)<<8 | (uint32(sum[offset+3]) & 0xff)
	return fmt.Sprintf("%06d", code%1000000)
}
