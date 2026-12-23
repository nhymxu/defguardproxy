# defguardproxy

A userspace WireGuard proxy for **DefGuard** built on top of [`wireproxy`](https://github.com/windtf/wireproxy).

Unlike plain `wireproxy`, `defguardproxy` separates **one-time device enrollment** (using the URL + authentication token from the DefGuard console) from **runtime proxying** (userspace WireGuard + optional MFA PSK exchange + SOCKS5/HTTP/SNI/TCP tunnels).

## Status

MVP scaffold:
- **User-device enrollment**: `defguardproxy enroll -u <URL> -t <TOKEN>`
  - Calls `POST /api/v1/enrollment/start` and `POST /api/v1/enrollment/create_device`
  - Generates a WireGuard Curve25519 keypair locally (private key never leaves your machine)
  - Stores profile JSON with `0600` permissions (default `~/.config/defguardproxy/profile.json`)
- **Runtime**: `defguardproxy run`
  - Uses `wireproxy`'s `ApplyDefGuardMFA` (DefGuard >= 2.2 multi-step `mfa-flow` with automatic fallback to legacy `client-mfa`), `StartDefGuardReauth`, and `StartWireguard`
  - Exposes a local SOCKS5/HTTP proxy (or loads any standard `wireproxy` INI snippet via `-proxy-config`)

> **Note:** Check your DefGuard instance's `/api-docs` to confirm the exact JSON schema returned by `/api/v1/enrollment/start` and `/api/v1/enrollment/create_device` for your DefGuard version, and adjust `internal/enroll/client.go` if needed.

## Usage

### 1. Enroll a device

```bash
defguardproxy enroll \
  -u https://vpn.example.com \
  -t <ENROLLMENT_TOKEN> \
  -name my-laptop
```

Optional MFA flags for headless use:
- `-mfa-method TOTP` (or `EMAIL`)
- `-totp-env DEFGUARD_TOTP_SECRET` (env var name holding your base32 TOTP secret)
- `-reauth-interval 3600` (seconds; `0` disables periodic PSK re-auth)

### 2. Inspect enrolled profile

```bash
defguardproxy status
```

### 3. Run the proxy

```bash
defguardproxy run -socks5 127.0.0.1:25344
```

Or pass a standard `wireproxy` INI snippet for HTTP/SNI/TCP tunnels or `TunnelDomains`:

```bash
defguardproxy run -proxy-config ./proxy.conf
```

## Build

By default, `go.mod` uses `replace github.com/windtf/wireproxy => ../wireproxy`.

```bash
go build ./cmd/defguardproxy
go test ./...
```
