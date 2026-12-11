---
status: accepted
---

# Downstream services read access data through a versioned SQL contract, not a REST API

Every DataFarm service that needs to know what a user may reach reads the IAM database directly, through the `iam_api_v1` schema (views and `SECURITY DEFINER` functions) and listens on the `iam_v1_changes` notification channel to invalidate caches. The private `iam` schema is never visible to readers. A Rust `iam-reader` crate in this workspace is the only client library. No read REST API is exposed; REST exists only for administering IAM.

We chose this over a read REST API because every downstream service is, or is being rewritten as, a Rust service with network access to the IAM database, and access checks sit on the hot path of every request. A direct query avoids an extra network hop and another service to keep available, and change notifications give caches precise invalidation.

## Consequences

- The SQL contract is the single source of truth. Readers must not drift from it; contract tests run against the real migrations.
- Breaking changes ship as `iam_api_v2` alongside v1 until all consumers have moved. Additive changes bump `meta.minor`.
- Consumers outside Rust, or without database access (for example third parties), are not served by this contract. Revisit with a read API if that need appears.
- Readers need a Postgres login role in `iam_reader`; the IAM database becomes a shared dependency of all downstream services.
