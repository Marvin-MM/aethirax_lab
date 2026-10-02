# Reverse proxy

`Caddyfile` serves the server's public endpoints and the hosted web app on one origin (§17.7, ADR 0002). The routing table is in [docs/operations.md](../../docs/operations.md#listeners-and-routing).

| Variable | Default | Meaning |
|---|---|---|
| `SITE_ADDRESS` | `:8080` | Listen address, or the domain when terminating TLS |
| `SERVER_UPSTREAM` | `server:5000` | Server public listener |
| `WEB_UPSTREAM` | `web:3000` | Web app |

The proxy strips the trusted `X-Aethirax-*` headers: only the web app may send them, and only to the server's private Interaction API listener.

Local run against processes on the host:

```sh
docker run --rm --network host -v "$PWD/Caddyfile:/etc/caddy/Caddyfile:ro" \
  -e SERVER_UPSTREAM=localhost:5000 -e WEB_UPSTREAM=localhost:3000 \
  caddy:2.10.2-alpine@sha256:4c6e91c6ed0e2fa03efd5b44747b625fec79bc9cd06ac5235a779726618e530d
```
