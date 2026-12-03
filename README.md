# goxy

A Go reverse proxy that exposes private origin HTTP services behind a public HTTPS endpoint over a QUIC tunnel.

## How it works

1. **Server** listens on TCP `:443` for public HTTPS traffic (`*.<domain>`) and on a UDP port for QUIC tunnel connections (`<domain>`), using Certmagic with Cloudflare DNS-01 for TLS certificates.
2. **Agent** runs alongside your origin, dials the server over QUIC (TLS 1.3, ALPN `goxy-tunnel`), and authenticates with a subdomain and password.
3. Incoming HTTPS requests for `<subdomain>.<domain>` are forwarded over a QUIC stream to a connected agent, which proxies them to the local origin over HTTP.

## Prerequisites

- Go 1.27+
- A domain managed on Cloudflare with DNS records pointing `<domain>` and `*.<domain>` to the server
- A Cloudflare API token with `Zone.DNS` **Edit** permission (for ACME DNS-01 challenges)

## Usage

### Server

```bash
go run ./server -port <PORT> -domain <DOMAIN> -email <EMAIL> -cloudflare-api-token <CLOUDFLARE_API_TOKEN>
```

| Flag | Description |
| --- | --- |
| `-port` | UDP port to listen on for QUIC tunnel connections |
| `-domain` | Base domain name (proxy serves `*.<domain>` on `:443`) |
| `-email` | Email address for ACME / Let's Encrypt registration (required when not using `-tls-cert`/`-tls-key`) |
| `-cloudflare-api-token` | Cloudflare API token with `Zone.DNS` Edit permission (required when not using `-tls-cert`/`-tls-key`) |
| `-tls-cert` | Path to a TLS certificate file (skips ACME/Cloudflare, useful for local testing) |
| `-tls-key` | Path to a TLS private key file (skips ACME/Cloudflare) |

### Agent

```bash
go run ./agent -proxy-address <PROXY_ADDRESS> -origin-address <ORIGIN_ADDRESS> -subdomain <SUBDOMAIN> -password <PASSWORD>
```

| Flag | Description |
| --- | --- |
| `-proxy-address` | Server QUIC address (`host:port`) |
| `-origin-address` | Local origin address (`host:port`, e.g. `127.0.0.1:8080`) |
| `-subdomain` | Subdomain label to claim (`3`–`63` alphanumeric/hyphen characters) |
| `-password` | Secret for the subdomain |

Multiple agents can connect for the same subdomain using the same password; requests are distributed randomly across active connections.

### Origin (example)

A minimal test origin server is included:

```bash
go run ./origin-example -port <PORT>
```

## Running Locally (without Cloudflare)

1. Generate a self-signed wildcard certificate (no local CA installation or `/etc/hosts` changes required):

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout dev.key -out dev.crt -days 7 -subj "/CN=goxy.test" \
  -addext "subjectAltName=DNS:goxy.test,DNS:*.goxy.test,IP:127.0.0.1"
```

1. Start the example origin, server, and agent in separate terminals:

```bash
go run ./origin-example -port 8080
go run ./server -port 4443 -domain goxy.test -tls-cert dev.crt -tls-key dev.key
SSL_CERT_FILE=dev.crt go run ./agent -proxy-address 127.0.0.1:4443 -origin-address 127.0.0.1:8080 -subdomain myapp -password secret
```

1. Send a request through the proxy:

```bash
curl --cacert dev.crt --resolve myapp.goxy.test:443:127.0.0.1 https://myapp.goxy.test/200
```

## Notes

- **Subdomain registration:** The first agent to connect for an unused subdomain registers it with an Argon2id hash of the password. Subsequent connections for that subdomain must provide the same password. Subdomains with no active connections are cleaned up after 7 days.
- **Reserved subdomains:** `admin`, `beta`, `blog`, `ftp`, `imap`, `mail`, `pop`, `pop3`, `sftp`, `smtp`, `ssl`, `www`.
