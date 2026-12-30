# DataFarm IAM: handoff for downstream/sibling repos

Read `GLOSSARY.md` (vocabulary) and `docs/adr/` (why) alongside this. The HTTP contract is `openapi.v1.json` (snapshot of `/api-docs/openapi.json`, v1 is additive-only).

## What it is
IAM decides which users reach which devices, at what role. Keycloak owns identity (flat organizations); IAM adds the node tree, devices, and grants on top. Access flows only downward; hierarchies only grow downward.

## Two surfaces
- **Reads: versioned SQL contract, no REST** (ADR 0001). Use the `iam-reader` crate (`reader/`) against schema `iam_api_v1`, plus `LISTEN iam_v1_changes` for cache invalidation. Never touch the private `iam` schema. Needs a Postgres login in role `iam_reader`.
- **Writes: admin REST API** (`resource-manager/api`, crate `resources-api`), port 8080, Swagger UI at `/swagger-ui/`.

## Admin API auth
- Bearer JWT from Keycloak realm `DataFarm`, verified against the realm JWKS; `iss` must equal `KEYCLOAK_ISSUER` exactly.
- `azp` must be in the `ADMIN_ALLOWED_AZP` allowlist (comma-separated OAuth client ids). Third-party `azp` -> 403; missing/expired token -> 401.
- The caller is the token `sub`, which must be an IAM user holding an `admin` grant on the target node or an ancestor. Every mutation is audited with `azp` and caller.
- Unknown device/grant/user returns 404 only to root admins, otherwise 403.

## Admin UI read endpoints (additive, issue #6)
All require admin on the node (or the user's home node) or an ancestor, with the usual 403-vs-404 rule.
- `GET /v1/nodes/{id}/tree`: the node and its descendants, parents first.
- `GET /v1/nodes/{id}/devices`: devices directly on the node.
- `GET /v1/nodes/{id}/grants`: active grants on the node and its ancestors (inherited); expired ones carry `expired: true`, revoked are omitted.
- `GET /v1/nodes/{id}/users`: users homed on the node.
- `GET /v1/users/{id}/grants`: the user's active grants.
- Self-read: a caller may always `GET /v1/users/{id}` and `GET /v1/users/{id}/grants` for their own id, admin or not. It is read-only and grants no management power; the UI uses it to find the logged-in user's administered trees.
- `iam.devices.name` is nullable; the migration was edited in place, so dev DBs must be dropped and re-migrated. `iam_api_v1.device_placement` and `iam-reader`'s `DevicePlacement` expose `name`, also added by editing the migration in place.

## Running state (dev)
- Keycloak client `datafarm-admin` (public, standard flow + PKCE, direct grants off) and Keycloak user `entity@datafarm.co.za`, bootstrapped as the DataFarm root node's admin (`resources bootstrap`, idempotent). That user must set a password in the Keycloak console.
- Env for the API: `DATABASE_URL`, `KEYCLOAK_ISSUER`, `ADMIN_ALLOWED_AZP`, `KEYCLOAK_WEBHOOK_SECRET`.
- Bootstrap usage: `cargo run resources bootstrap <root-name> <keycloak-sub> [email]`

## For the device provisioner
- Per the glossary, the provisioner acts as the **Organization account** (DataFarm's is `datafarm-admin`). It needs its own OAuth client added to `ADMIN_ALLOWED_AZP`, and that account needs an `admin` grant at or above the nodes it provisions into.
- **Every new client that uses a Keycloak service account must be bootstrapped first.** Enabling "Service accounts" on a client creates a hidden Keycloak user (`service-account-<clientId>`) with its own `sub`, which is not the `sub` of `datafarm-admin`/`entity@...`. IAM only learns about users via the Keycloak webhook, and that does not reliably deliver service-account users, so the `sub` is unknown to IAM and the API returns 403 "admin grant required" even though the token and `azp` are valid. Steps: (1) add the client id to `ADMIN_ALLOWED_AZP`; (2) read the service account's `sub` from Keycloak (client -> Service account roles -> user, or decode a token); (3) run `cargo run resources bootstrap <root-name> <service-account-sub> <placeholder-email>` (pass an explicit email, the default is `entity@datafarm.co.za`).
- Device creation: `POST /v1/devices` (device id + node id + optional `name`; the provisioner can send a human-readable `name`). Rename or clear it with `PATCH /v1/devices/{id}` (admin on the device's node or an ancestor; audited). Still non-idempotent. Move: `PUT /v1/devices/{id}/node` (needs admin over both nodes).

## Reader gaps for a provisioner (open)
`iam-reader` is built for user->device access checks. It exposes `nodes`, `user_context`, `scope`, `roles_on_device`, `accessible_devices(_with_roles)`, `device_placement`, `user_org`, `device_org`, and `changes`.

`user_org` and `device_org` return the nearest organization node at or above a user's home node or a device, plus the next organization above it. Use them to attribute usage. They were added to the v1 migration in place, so dev DBs must be dropped and re-migrated.

## Keycloak login theme
- Theme source: `keycloak-theme/datafarm/login/` (extends the stock `keycloak.v2` login theme, Keycloak 26.8; CSS and images only).
- Deploy: mount or copy `keycloak-theme/datafarm` to Keycloak's `themes/datafarm` directory (e.g. `/opt/keycloak/themes/datafarm`), then restart Keycloak.
- Enable for the admin UI only: realm `DataFarm` -> Clients -> `datafarm-admin-ui` -> Login settings -> Login theme = `datafarm`. Other clients keep their current look.
- Background is a copy of `resource-manager/ui/assets/orange-orchard.png` (`resources/img/background.png`).
- Brand tokens: `resource-manager/ui/styles/brand.css` is the source; the theme carries a copy at `resources/css/brand.css`.
- Logos are copies of `resource-manager/ui/assets/logo-*.svg`; update both when the brand changes.

## Admin UI crate (`resource-manager/ui`)

- Server-rendered (axum + askama), no DB, one embedded stylesheet (`styles/brand.css` + `styles/app.css`), static files in `static/`.
- Keycloak client `datafarm-admin-ui` (confidential, auth code + PKCE). It forwards the user's own access token to the admin API (ADR 0003), so the client must be in `ADMIN_ALLOWED_AZP`.
- Env (`.env` via dotenvy): `KEYCLOAK_ISSUER`, `UI_CLIENT_ID`, `UI_CLIENT_SECRET`, `API_BASE_URL`, `UI_PUBLIC_URL`, `UI_BIND` (default `0.0.0.0:8083`).
- Keycloak client URLs: redirect `{UI_PUBLIC_URL}/auth/callback`, post-logout `{UI_PUBLIC_URL}/`.
- `KEYCLOAK_ISSUER` must match the token `iss` the API expects, so browse Keycloak via the same hostname (`keycloak` in `/etc/hosts`).
- Creating the client (realm `DataFarm` -> Clients -> Create client):
  1. Client type OpenID Connect, client ID `datafarm-admin-ui`.
  2. Client authentication **on**; Standard flow only (direct access grants and service accounts off).
  3. Set the redirect and post-logout URIs above.
  4. Advanced -> PKCE code challenge method `S256`.
  5. Copy the secret from the Credentials tab into `UI_CLIENT_SECRET`.
  6. Add `datafarm-admin-ui` to the API's `ADMIN_ALLOWED_AZP` and restart the API.
- Run it with `cargo run -p ui`.
- Moving devices: tick devices on a node, press Move, tap the destination in the tree, confirm. It applies at once; the UI calls `PUT /v1/devices/{id}/node` once per device, so a batch can partly succeed (failures are listed by name). A device that has left the source node since the page loaded is not moved. This flow needs JavaScript.
- Sessions: in-memory behind the `SessionStore` trait (lost on restart). Cookie `df_admin_session`.
- The home page needs `GET /v1/users/{id}/grants` (issue #6); until then it shows "Not available".
- Tests: `cargo test -p ui` (fake OIDC provider + fake API).
