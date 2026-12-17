## Agent skills

### Issue tracker

Issues are tracked in GitHub Issues (datafarm-software/datafarm-iam) via the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

Default five-label vocabulary (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: one `GLOSSARY.md` + `docs/adr/` at the repo root. See `docs/agents/domain.md`.

## Dev workspace

Containers reach each other by service name:
- Postgres (PostGIS) at `postgis:5432`.
- Keycloak 26.8, realm `DataFarm` (stock login theme is `keycloak.v2`, PatternFly 5). Inside the Docker network it is reachable as `<magicdns>:8085`, not `keycloak:8080`.

The developer's browser is on an Android tablet that reaches the Docker host over Tailscale (no `/etc/hosts`), so Keycloak, the UI (8083) and the API (8080) are reached through the host's Tailscale MagicDNS name, and the issuer must be identical from the browser and from containers. Read `docs/agents/dev-networking.md` before touching `KEYCLOAK_ISSUER`, `UI_PUBLIC_URL` or Keycloak client URLs. The real hostname is in the gitignored `.env` files.
