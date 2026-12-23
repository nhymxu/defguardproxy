package main

import (
	"flag"
	"fmt"
	"os"
	"runtime/debug"
	"strings"

	"github.com/nhymxu/defguardproxy/internal/enroll"
	"github.com/nhymxu/defguardproxy/internal/profile"
	"github.com/nhymxu/defguardproxy/internal/runner"
)

var version = "dev"

func getVersion() string {
	if version != "" && version != "dev" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "dev"
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "enroll":
		err = cmdEnroll(os.Args[2:])
	case "run":
		err = cmdRun(os.Args[2:])
	case "status":
		err = cmdStatus(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("defguardproxy %s\n", getVersion())
		return
	case "help", "-h", "--help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `defguardproxy - userspace WireGuard proxy for DefGuard

Usage:
  defguardproxy enroll -u <url> -t <token> [flags]
  defguardproxy run [flags]
  defguardproxy status [-profile <path>]
  defguardproxy version

Commands:
  enroll   Enroll this device using a DefGuard URL and one-time token
  run      Start the userspace WireGuard tunnel and SOCKS5/HTTP proxy
  status   Show enrolled device and location summary
  version  Print version
`)
}

func defaultProfilePath() string {
	p, err := profile.DefaultPath()
	if err != nil {
		return "profile.json"
	}
	return p
}

func cmdEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	url := fs.String("u", "", "DefGuard enrollment URL (e.g. https://vpn.example.com)")
	token := fs.String("t", "", "One-time enrollment authentication token")
	name := fs.String("name", "", "Device name (defaults to hostname)")
	outPath := fs.String("profile", defaultProfilePath(), "Output profile JSON path")
	insecure := fs.Bool("insecure", false, "Skip TLS certificate verification")
	mfaMethod := fs.String("mfa-method", "", "Default MFA method to store (TOTP or EMAIL)")
	totpEnv := fs.String("totp-env", "", "Environment variable name holding base32 TOTP secret")
	reauth := fs.Int("reauth-interval", 0, "Periodic MFA re-auth interval in seconds (0 = disabled)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	deviceName := strings.TrimSpace(*name)
	if deviceName == "" {
		hn, err := os.Hostname()
		if err != nil || strings.TrimSpace(hn) == "" {
			deviceName = "defguardproxy"
		} else {
			deviceName = hn
		}
	}

	client, err := enroll.NewClient(enroll.Options{
		URL:         *url,
		Token:       *token,
		DeviceName:  deviceName,
		InsecureTLS: *insecure,
	})
	if err != nil {
		return err
	}

	p, err := client.Enroll(*token, deviceName)
	if err != nil {
		return err
	}
	p.InsecureTLS = *insecure
	p.MFAMethod = strings.ToUpper(strings.TrimSpace(*mfaMethod))
	p.TOTPSecretEnv = strings.TrimSpace(*totpEnv)
	p.ReauthInterval = *reauth

	if err := profile.Save(*outPath, p); err != nil {
		return err
	}

	fmt.Printf("Enrolled device %q (id=%d) at %s\n", p.DeviceName, p.DeviceID, p.EdgeURL)
	fmt.Printf("Public key: %s\n", p.PublicKey)
	fmt.Printf("Locations:  %d\n", len(p.Locations))
	for _, loc := range p.Locations {
		fmt.Printf("  - id=%d name=%q endpoint=%s mfa=%v\n", loc.ID, loc.Name, loc.Endpoint, loc.MFAEnabled)
	}
	fmt.Printf("Saved profile to %s\n", *outPath)
	return nil
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	profilePath := fs.String("profile", defaultProfilePath(), "Path to enrolled profile JSON")
	locationID := fs.Int64("location", 0, "Location ID to connect to (0 = first location)")
	proxyCfg := fs.String("proxy-config", "", "Optional wireproxy INI snippet for [Socks5]/[http]/[SNI]/tunnels")
	socks5 := fs.String("socks5", "127.0.0.1:25344", "SOCKS5 bind address (ignored when -proxy-config is set)")
	httpAddr := fs.String("http", "", "HTTP proxy bind address (ignored when -proxy-config is set)")
	keepAlive := fs.Int("keepalive", 25, "WireGuard PersistentKeepalive in seconds")
	mfaMethod := fs.String("mfa-method", "", "Override MFA method (TOTP or EMAIL)")
	noMFA := fs.Bool("no-mfa", false, "Disable MFA exchange")
	silent := fs.Bool("silent", false, "Silence wireguard-go logs")
	if err := fs.Parse(args); err != nil {
		return err
	}

	p, err := profile.Load(*profilePath)
	if err != nil {
		return err
	}

	return runner.Run(runner.Options{
		Profile:     p,
		LocationID:  *locationID,
		ProxyConfig: *proxyCfg,
		Socks5Bind:  *socks5,
		HTTPBind:    *httpAddr,
		KeepAlive:   *keepAlive,
		MFAMethod:   *mfaMethod,
		NoMFA:       *noMFA,
		Silent:      *silent,
	})
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	profilePath := fs.String("profile", defaultProfilePath(), "Path to enrolled profile JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	p, err := profile.Load(*profilePath)
	if err != nil {
		return err
	}

	fmt.Printf("Profile:     %s\n", *profilePath)
	fmt.Printf("Edge URL:    %s\n", p.EdgeURL)
	fmt.Printf("Device:      %s (id=%d)\n", p.DeviceName, p.DeviceID)
	fmt.Printf("Public key:  %s\n", p.PublicKey)
	fmt.Printf("Enrolled at: %s\n", p.EnrolledAt.Format("2006-01-02T15:04:05Z07:00"))
	fmt.Printf("Locations (%d):\n", len(p.Locations))
	for _, loc := range p.Locations {
		fmt.Printf("  - id=%d name=%q addr=%s endpoint=%s mfa=%v\n",
			loc.ID, loc.Name, strings.Join(loc.Address, ","), loc.Endpoint, loc.MFAEnabled)
	}
	return nil
}
