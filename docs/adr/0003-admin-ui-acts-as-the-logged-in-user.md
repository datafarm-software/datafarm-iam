---
status: accepted
---

# The admin UI acts as the logged-in user, not as a service principal

The admin UI is its own Keycloak client (`datafarm-admin-ui`, confidential, authorization code with PKCE). A DataFarm employee logs in through Keycloak, and the UI server forwards that user's own access token to the admin API as the bearer token. The token has `azp = datafarm-admin-ui` and `sub = the employee`, so the API's existing gates apply unchanged: `azp` on the allowlist, and an `admin` grant for the `sub` on the target node or an ancestor.

We chose this over having the UI authenticate as a service account (client credentials) and act on behalf of whoever is logged in. That would need the service account to hold a root admin grant, which gives every employee who can log in root power. The UI would then have to reimplement "which nodes may this person administer", duplicating the API's authorization, and audit rows would name the service account instead of the person.

## Consequences

- Authorization and audit stay in one place, the API. The UI has no privileges of its own and no database access.
- Vendor admins can use the same UI later without code changes, since they see only the subtree they administer.
- The UI must hold and refresh each user's tokens server-side. Sessions are in memory behind a trait for now, so a UI restart logs everyone out.
- `datafarm-admin-ui` must be added to `ADMIN_ALLOWED_AZP`. No service-account bootstrapping is needed for it.
