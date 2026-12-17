# Dev networking (Keycloak, UI, API)

Read this before touching Keycloak client URLs, `KEYCLOAK_ISSUER`, `UI_PUBLIC_URL`, or anything about how containers and the browser reach each other.

## The three networks

1. **Docker network**: the dev workspace, Keycloak, Postgres (`postgis`) and the services run as containers on one compose network. They reach each other by service name (`postgis:5432`).
2. **Docker host**: the remote machine that runs those containers. Container ports are published on it. The API listens on host port 8080, the admin UI on 8083, Keycloak on 8085.
3. **Tailscale**: the developer works from an Android tablet (Termius + Chrome), which reaches the Docker host only through Tailscale. The browser uses the host's MagicDNS name (`<magicdns>` below; the real value is in the gitignored `.env` files). The tablet cannot edit `/etc/hosts`, so DNS tricks on the client are not an option.

## The rule that ties them together

The Keycloak token `iss` follows the hostname the browser used, and the API requires `iss == KEYCLOAK_ISSUER` exactly. So **one URL must reach Keycloak identically from the browser and from the containers**:

- Issuer: `http://<magicdns>:8085/realms/DataFarm`.
- Browser (via Tailscale): `<magicdns>:8085` resolves to the Docker host, whose published port 8085 reaches Keycloak.
- Containers: the Keycloak service has a **network alias equal to `<magicdns>`**, so the same name resolves to the Keycloak container on the Docker network.
- The port must also match on both sides: Keycloak runs with `KC_HTTP_PORT=8085` and publishes `8085:8085`. Publishing `8085:8080` breaks container access (nothing listens on 8085 inside the network).

Do not use `keycloak:8080` in env files or client settings; the browser cannot resolve it.

## Settings that must agree

| Where | Value |
|---|---|
| `KEYCLOAK_ISSUER` (API `.env`, UI `.env`) | `http://<magicdns>:8085/realms/DataFarm` |
| `UI_PUBLIC_URL` (UI `.env`) | `http://<magicdns>:8083` |
| Client `datafarm-admin-ui`: redirect URI | `http://<magicdns>:8083/auth/callback` |
| Client `datafarm-admin-ui`: post-logout redirect URI | `http://<magicdns>:8083/` (**trailing slash**; matched exactly) |
| Client `datafarm-admin-ui`: root / home URL | `http://<magicdns>:8083` |
| Realm `DataFarm` and `master`: Require SSL | `None` (the host is not "private" to Keycloak; otherwise "HTTPS required") |
| `API_BASE_URL` (UI `.env`) | `http://localhost:8080` |

## Troubleshooting

- **"HTTPS required"**: realm `sslRequired` is not `NONE`. Direct SQL edits (`realm.ssl_required = 'NONE'`) need a Keycloak restart because realms are cached; prefer the admin console or `kcadm.sh`.
- **UI log "identity provider unreachable ... :8085"**: the container port does not match the issuer port (see above), or the alias is missing.
- **"Invalid redirect" on logout**: the UI sends `post_logout_redirect_uri = UI_PUBLIC_URL + "/"`; the client's valid post-logout URIs must contain exactly that (or a `/*` wildcard).
- **API 401 with a valid-looking token**: `iss` differs from `KEYCLOAK_ISSUER`, usually because the browser logged in via a different hostname or port.
- **Realm lost after recreating Keycloak**: Keycloak data must be persisted (own database or a mounted data directory). After a realm rebuild, the IAM database holds stale user and organization ids; re-run `resources bootstrap` for the new admin `sub`.
- The compose file lives outside this repo; do not edit it from here, tell the user what to change.
