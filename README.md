# defguardproxy

A userspace WireGuard proxy for **DefGuard** built on top of [`wireproxy`](https://github.com/windtf/wireproxy).

Unlike plain `wireproxy`, `defguardproxy` separates **one-time device enrollment** (using the URL + authentication token from the DefGuard console) from **runtime proxying** (userspace WireGuard + optional MFA PSK exchange + SOCKS5/HTTP/SNI/TCP tunnels).

## Status

- **User-device enrollment**: `defguardproxy enroll -u <URL> -t <TOKEN>`
  - Calls `POST /api/v1/enrollment/start` and `POST /api/v1/enrollment/create_device`
  - Generates a WireGuard Curve25519 keypair locally (private key never leaves your machine)
  - Stores profile JSON with `0600` permissions (default: `~/.config/defguardproxy/profile.json`)
- **Runtime**: `defguardproxy run`
  - Runs DefGuard MFA exchange via `internal/mfa` (DefGuard >= 2.2 multi-step `mfa-flow` with automatic fallback to legacy `client-mfa`), optional periodic PSK re-auth, and `wireproxy.StartWireguard`
  - Exposes a local SOCKS5/HTTP proxy (or loads any standard `wireproxy` INI snippet via `-proxy-config`)

## Usage

### 1. Enroll a device

```bash
defguardproxy enroll \
  -u https://vpn.example.com \
  -t <ENROLLMENT_TOKEN> \
  -name my-laptop
```

By default, the enrolled profile is saved to:

```text
~/.config/defguardproxy/profile.json
```

(with `0600` permissions). Pass `-profile <path>` to save to a custom location:

```bash
defguardproxy enroll -u https://vpn.example.com -t <ENROLLMENT_TOKEN> -profile ./profile.json
```

Optional MFA flags for headless use:
- `-mfa-method TOTP` (or `EMAIL`)
- `-totp-env DEFGUARD_TOTP_SECRET` (env var name holding your base32 TOTP secret)
- `-reauth-interval 3600` (seconds; `0` disables periodic PSK re-auth)

### 2. Inspect enrolled profile

```bash
defguardproxy status
# or with a custom path:
defguardproxy status -profile ./profile.json
```

### 3. Run the proxy

```bash
defguardproxy run -socks5 127.0.0.1:25344
# or with a custom profile path:
defguardproxy run -profile ./profile.json -socks5 127.0.0.1:25344
```

Or pass a standard `wireproxy` INI snippet for HTTP/SNI/TCP tunnels or `TunnelDomains`:

```bash
defguardproxy run -proxy-config ./proxy.conf
```

## Build

`go.mod` pins `github.com/windtf/wireproxy` to the `github.com/nhymxu/wireproxy` `master` mirror.

```bash
make build
make test
```
