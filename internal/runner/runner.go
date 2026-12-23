package runner

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/nhymxu/defguardproxy/internal/mfa"
	"github.com/nhymxu/defguardproxy/internal/profile"
	"github.com/windtf/wireproxy"
	"golang.zx2c4.com/wireguard/device"
)

// Options controls how defguardproxy starts the WireGuard tunnel and local proxies.
type Options struct {
	Profile     *profile.Profile
	LocationID  int64
	ProxyConfig string // optional path to a wireproxy INI file with [Socks5]/[http]/[SNI]/tunnel sections
	Socks5Bind  string // convenience flag when no ProxyConfig is given
	HTTPBind    string // convenience flag when no ProxyConfig is given
	KeepAlive   int    // default PersistentKeepalive in seconds
	MFAMethod   string // override profile MFA method (TOTP, EMAIL, or empty for auto)
	NoMFA       bool   // skip MFA exchange even if location marks mfa_enabled=true
	Silent      bool
}

// BuildWireProxyConfig generates a temporary wireproxy INI file combining the
// enrolled DefGuard profile and any user-provided proxy/tunnel sections, then
// parses it via wireproxy.ParseConfig so all wireproxy features work identically.
// It also returns the DefGuard MFA configuration (nil when MFA is disabled).
func BuildWireProxyConfig(opts Options) (*wireproxy.Configuration, *mfa.Config, string, error) {
	loc, err := opts.Profile.SelectLocation(opts.LocationID)
	if err != nil {
		return nil, nil, "", err
	}
	if len(loc.Address) == 0 {
		return nil, nil, "", fmt.Errorf("location %d has no assigned address", loc.ID)
	}
	if loc.GatewayPubKey == "" {
		return nil, nil, "", fmt.Errorf("location %d has no gateway public key", loc.ID)
	}
	if loc.Endpoint == "" {
		return nil, nil, "", fmt.Errorf("location %d has no endpoint", loc.ID)
	}

	keepAlive := opts.KeepAlive
	if keepAlive <= 0 {
		keepAlive = 25
	}

	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", opts.Profile.PrivateKey)
	fmt.Fprintf(&b, "Address = %s\n", strings.Join(loc.Address, ", "))
	if len(loc.DNS) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(loc.DNS, ", "))
	}
	if loc.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", loc.MTU)
	}
	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", loc.GatewayPubKey)
	fmt.Fprintf(&b, "Endpoint = %s\n", loc.Endpoint)
	if len(loc.AllowedIPs) > 0 {
		fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(loc.AllowedIPs, ", "))
	} else {
		b.WriteString("AllowedIPs = 0.0.0.0/0, ::/0\n")
	}
	fmt.Fprintf(&b, "PersistentKeepalive = %d\n", keepAlive)

	var mfaCfg *mfa.Config
	useMFA := !opts.NoMFA && (loc.MFAEnabled || opts.MFAMethod != "" || opts.Profile.MFAMethod != "")
	if useMFA {
		methodName := opts.MFAMethod
		if methodName == "" {
			methodName = opts.Profile.MFAMethod
		}
		if methodName == "" {
			methodName = "TOTP"
		}
		method, err := mfa.ParseMethod(methodName)
		if err != nil {
			return nil, nil, "", err
		}
		methods, err := mfa.ParseMethods(opts.Profile.MFAMethods)
		if err != nil {
			return nil, nil, "", err
		}
		contract := opts.Profile.MFAContract
		if contract == "" {
			contract = "auto"
		}
		var totpSecret string
		if opts.Profile.TOTPSecretEnv != "" {
			totpSecret = os.Getenv(opts.Profile.TOTPSecretEnv)
		}
		mfaCfg = &mfa.Config{
			URL:                opts.Profile.EdgeURL,
			LocationID:         loc.ID,
			Method:             method,
			Methods:            methods,
			Contract:           contract,
			TotpSecret:         totpSecret,
			InsecureSkipVerify: opts.Profile.InsecureTLS,
			ReauthInterval:     opts.Profile.ReauthInterval,
		}
	}

	if opts.ProxyConfig != "" {
		extra, err := os.ReadFile(opts.ProxyConfig)
		if err != nil {
			return nil, nil, "", fmt.Errorf("read proxy config: %w", err)
		}
		b.WriteString("\n")
		b.Write(extra)
		b.WriteString("\n")
	} else {
		if opts.Socks5Bind != "" {
			fmt.Fprintf(&b, "\n[Socks5]\nBindAddress = %s\n", opts.Socks5Bind)
		}
		if opts.HTTPBind != "" {
			fmt.Fprintf(&b, "\n[http]\nBindAddress = %s\n", opts.HTTPBind)
		}
	}

	tmpDir, err := os.MkdirTemp("", "defguardproxy-*")
	if err != nil {
		return nil, nil, "", fmt.Errorf("create temp config dir: %w", err)
	}
	tmpPath := filepath.Join(tmpDir, "wireproxy.conf")
	if err := os.WriteFile(tmpPath, []byte(b.String()), 0o600); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, nil, "", fmt.Errorf("write temp config: %w", err)
	}

	conf, err := wireproxy.ParseConfig(tmpPath)
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, nil, "", fmt.Errorf("parse generated wireproxy config: %w", err)
	}
	return conf, mfaCfg, tmpDir, nil
}

// Run performs MFA (if enabled), starts the userspace WireGuard tunnel, launches
// all configured proxy/tunnel routines, and blocks until SIGINT/SIGTERM.
func Run(opts Options) error {
	conf, mfaCfg, tmpDir, err := BuildWireProxyConfig(opts)
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	mfaSession, err := mfa.Apply(mfaCfg, conf, mfa.Options{})
	if err != nil {
		return fmt.Errorf("defguard MFA: %w", err)
	}

	logLevel := device.LogLevelVerbose
	if opts.Silent {
		logLevel = device.LogLevelSilent
	}
	tun, err := wireproxy.StartWireguard(conf, logLevel)
	if err != nil {
		return fmt.Errorf("start wireguard: %w", err)
	}
	defer tun.Dev.Close()

	if mfaSession != nil && len(conf.Device.Peers) > 0 {
		mfaSession.StartReauth(tun, conf.Device.Peers[0].PublicKey)
	}

	for _, spawner := range conf.Routines {
		go spawner.SpawnRoutine(tun)
	}

	log.Printf("defguardproxy running (device=%s, edge=%s)\n", opts.Profile.DeviceName, opts.Profile.EdgeURL)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Printf("shutting down defguardproxy\n")
	return nil
}
