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

## Running state (dev)
- Keycloak client `datafarm-admin` (public, standard flow + PKCE, direct grants off) and Keycloak user `datafarm-admin@datafarm.invalid` (sub `933bdcd9-611d-47b3-a4b6-dac05c12b680`), bootstrapped as the DataFarm root node's admin (`resources bootstrap`, idempotent). That user must set a password in the Keycloak console.
- Env for the API: `DATABASE_URL`, `KEYCLOAK_ISSUER`, `ADMIN_ALLOWED_AZP`, `KEYCLOAK_WEBHOOK_SECRET`.

## For the device provisioner
- Per the glossary, the provisioner acts as the **Organization account** (DataFarm's is `datafarm-admin`). It needs its own OAuth client added to `ADMIN_ALLOWED_AZP`, and that account needs an `admin` grant at or above the nodes it provisions into.
- Device creation: `POST /v1/devices` (device id + node id). Move: `PUT /v1/devices/{id}/node` (needs admin over both nodes).

## Reader gaps for a provisioner (open)
`iam-reader` is built for user->device access checks. It exposes `user_context`, `scope`, `roles_on_device`, `accessible_devices(_with_roles)`, `device_placement`, and `changes`. It does **not** expose:
- Node lookup: no way to list nodes, find a node by name/path, or walk children. There is no `GET /v1/nodes` either, so a provisioner can only learn node ids from its own account's `scope` (the nodes it holds grants on) or out of band.
- Devices by node (only per-user or per-device).
- The `iam_api_v1.meta` version/minor view.

Decide whether to add a node/device listing to the `iam_api_v1` contract (additive, bumps `meta.minor`) or a `GET /v1/nodes` to the admin API.
