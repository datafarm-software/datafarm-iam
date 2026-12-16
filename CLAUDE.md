## Agent skills

### Issue tracker

Issues are tracked in GitHub Issues (datafarm-software/datafarm-iam) via the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

Default five-label vocabulary (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: one `GLOSSARY.md` + `docs/adr/` at the repo root. See `docs/agents/domain.md`.

## Dev workspace

Services are reachable by hostname from the dev environment:
- Keycloak 26.8 at `keycloak:8080` (realm `DataFarm`; stock login theme is `keycloak.v2`, PatternFly 5).
- Postgres (PostGIS) at `postgis:5432`.
