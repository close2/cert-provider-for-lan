# cert-provider-for-lan

Minimal, security-hardened Rust service for issuing browser-trusted Let's Encrypt HTTPS certificates to LAN / IoT devices behind a Cloudflare Tunnel.

Supports both:
- **Managed Mode (ESP32 token client):** Server updates Cloudflare DNS, runs ACMEv2 `dns-01`, encrypts cached private keys at rest with `HKDF-SHA256(token)` + `ChaCha20-Poly1305`, and serves PEM bundles over `GET /v1/cert`.
- **`lancert.dev` / `acme-dns` Mode:** Compatible `POST /register/<ip>` and `POST /update` endpoints (plus `PUT /v1/ip` so devices can update DHCP IPs without re-registering) for native ACME clients (`toit-acme`, `lego`, `certbot`).

## Security Defaults
- Static Rust (`musl` + `rustls`) binary running in `FROM scratch` (`65532:65532`, read-only FS, `ALL` caps dropped, no host ports exposed).
- Private LAN IP allowlist only (RFC 1918 IPv4 + RFC 4193 IPv6 ULA).
- Optional `ADMIN_TOKEN` protecting `POST /register*` + `MAX_ACCOUNTS` quota.
- Only SHA-256 token hashes stored in `redb`; cached private keys encrypted using the device's bearer token.
- Hard suffix guard on all Cloudflare DNS mutations: only names strictly below `BASE_DOMAIN` or one of `EXTRA_BASE_DOMAINS` are ever touched.
- Automatic 2-year (`ACCOUNT_TTL_DAYS=730`) inactivity reaper that deletes Cloudflare DNS records before removing accounts.

## Quick Start
```bash
cp .env.example .env
# Edit .env with CF_API_TOKEN, CF_ZONE_ID, BASE_DOMAIN, ADMIN_TOKEN, CLOUDFLARE_TUNNEL_TOKEN
docker compose up -d --build
```
*(Ensure `/data` volume ownership allows UID `65532` if bind-mounting; named volume `cert_data` handles permissions cleanly or pre-chown `65532:65532`.)*

## Configuration
| Variable | Default | Description |
| --- | --- | --- |
| `BASE_DOMAIN` | *(required)* | Default base domain, e.g. `iot.hexe.monster` → devices get `<adj>-<noun>-<hex4>.iot.hexe.monster`. |
| `EXTRA_BASE_DOMAINS` | *(empty)* | Comma-separated additional base domains, e.g. `lan.hexe.monster`. Must live in the same Cloudflare zone (`CF_ZONE_ID`); duplicates and nested domains (one a suffix of another, incl. `BASE_DOMAIN`) are rejected at startup. |
| `CF_API_TOKEN`, `CF_ZONE_ID` | *(required)* | Cloudflare token with Zone → DNS → Edit on the zone. |
| `ADMIN_TOKEN` | *(empty)* | Protects `POST /register*` and admin deletion. |
| `DEFAULT_WILDCARD`, `ACME_DIRECTORY_URL`, `ACME_CONTACT_EMAIL`, `ACCOUNT_TTL_DAYS`, `RENEW_BEFORE_DAYS`, `MAX_ACCOUNTS`, `RATE_LIMIT_PER_MIN` | see `.env.example` | |

Each account remembers its base domain. Accounts created before v0.3.0 keep using `BASE_DOMAIN`. Removing a domain from `EXTRA_BASE_DOMAINS` while accounts still use it makes the suffix guard refuse their DNS updates; delete those accounts first.

## API Summary
- `POST /register/<ip>?wildcard=false&name=<label>&domain=<base-domain>` or `POST /register` (`{"ip": "192.168.1.50", "wildcard": false, "name": "mqtt", "domain": "lan.hexe.monster"}`) — requires `Authorization: Bearer <ADMIN_TOKEN>` when `ADMIN_TOKEN` is set.
  - `name` (optional): fixed hostname label instead of a random slug; a single DNS label (`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`, lowercased). `409 Conflict` if that host already exists in the chosen domain.
  - `domain` (optional, default `BASE_DOMAIN`): `BASE_DOMAIN` or one of `EXTRA_BASE_DOMAINS`, otherwise `400`.
  - The hostname is `<name or slug>.<domain>`, the ACME challenge is `_acme-challenge.<hostname>`, and the wildcard (if requested) is `*.<hostname>`.

  ```bash
  curl -X POST https://iot-cert.hexe.monster/register \
    -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
    -d '{"ip":"10.0.120.30","name":"mqtt","domain":"lan.hexe.monster"}'
  # 201 {"hostname":"mqtt.lan.hexe.monster","username":"<uuid>","password":"<token>",
  #      "subdomain":"mqtt","fulldomain":"_acme-challenge.mqtt.lan.hexe.monster","wildcard":false}
  ```
- `GET /v1/cert?ip=<optional>&wildcard=<optional>&force_renew=<optional>` — `Authorization: Bearer <token>`. Returns `200 OK` JSON (`hostname`, `cert_pem`, `key_pem`, `expires_at`, `wildcard`, `ip`) or `202 Accepted` (`Retry-After: 10`) while ACME validation finishes.
- `PUT /v1/ip` — `{"ip": "192.168.1.99", "wildcard": false}` (`Bearer <token>` or `X-Api-User` + `X-Api-Key`).
- `DELETE /v1/account` — `Bearer <token>` or `X-Api-User` + `X-Api-Key`. Deletes the device's Cloudflare DNS records and removes its account.
- `DELETE /v1/account/<username|subdomain|hostname>` — `Authorization: Bearer <ADMIN_TOKEN>`. Admin cleanup endpoint removing an account and its Cloudflare DNS records. A bare subdomain addresses `BASE_DOMAIN`; use the full hostname (e.g. `mqtt.lan.hexe.monster`) for accounts on extra domains.
- `POST /update` — `X-Api-User` + `X-Api-Key`, `{"subdomain": "<slug>", "txt": "<43-char-base64url>"}`.
