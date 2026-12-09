-- =====================================================================
-- 4: database-managed audit trail
--
-- Depends on migration 1 (the triggers attach to the private iam tables).
-- Independent of migrations 2 and 3.
--
-- The database captures every change to nodes, users, devices and grants by itself, so
-- no code path can skip it: the writer service, psql sessions, later migrations and
-- move_node() are all covered.
--
-- Captured by the trigger
--   op, target_type, target_id, changes, txid, db_role, subject_user_id, scope
--
-- Supplied by the application per transaction, via iam.audit_set_context()
--   actor, on_behalf_of, authorized_via, action (optional override), reason,
--   trace_id, request_id, session_id, source_ip, user_agent, channel
--
-- Rules
--   * Every audited write must run inside a transaction that called
--     iam.audit_set_context(). Without it the write FAILS. Use actor 'system' for
--     bootstrap, fixtures and ops work: it is stored as actor_id NULL.
--   * The log is append-only. The writer role has SELECT only; rows are produced by the
--     SECURITY DEFINER trigger, so the writer cannot forge entries. Triggers also reject
--     update, delete and truncate for everyone else.
--   * `changes` is shaped by op:
--       I  the full new row
--       D  the full old row (the only surviving record of a hard-deleted row)
--       U  only the changed columns: {"status": {"old": "active", "new": "disabled"}}
--   * scope_paths holds the ltree path(s) of the node(s) the change sits under, as they
--     were at the time (old and new for moves). It deliberately has no foreign key,
--     because nodes are hard-deleted and the log must outlive them.
-- =====================================================================

-- ---------------------------------------------------------------------
-- Table
-- ---------------------------------------------------------------------

CREATE TABLE iam.audit_log (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  at              timestamptz NOT NULL DEFAULT now(),
  txid            bigint      NOT NULL DEFAULT txid_current(),  -- groups the rows of one transaction
  db_role         text        NOT NULL DEFAULT session_user,    -- login role that actually connected

  -- who
  actor_id        uuid REFERENCES iam.users(id),                -- NULL = system
  on_behalf_of    uuid REFERENCES iam.users(id),                -- support staff acting inside a tenant
  authorized_via  uuid,                                         -- grant id that permitted the action

  -- what
  op              text NOT NULL CHECK (op IN ('I', 'U', 'D')),
  action          text NOT NULL,                                -- e.g. 'grant.revoke', 'node.move'
  target_type     text NOT NULL CHECK (target_type IN ('node', 'user', 'device', 'grant')),
  target_id       text NOT NULL,                                -- text: fits uuids and device ids
  changes         jsonb NOT NULL,
  reason          text,

  -- affected
  subject_user_id text PRIMARY KEY NOT NULL UNIQUE REFERENCES iam.users(id),                -- whose access/identity is affected
  scope_node_id   uuid,                                         -- no FK: nodes get deleted
  scope_paths     ltree[] NOT NULL DEFAULT '{}',

  -- origin
  trace_id        text,
  request_id      text,
  session_id      text,
  source_ip       text,
  user_agent      text,
  channel         text
);

COMMENT ON COLUMN iam.audit_log.action IS
  'Intent label. Derived by the trigger (grant.revoke, user.status, node.move, device.move, '
  '<type>.create|update|delete) unless the application overrides it via app.action.';

CREATE INDEX audit_target_idx  ON iam.audit_log (target_type, target_id, at DESC);
CREATE INDEX audit_actor_idx   ON iam.audit_log (actor_id, at DESC);
CREATE INDEX audit_subject_idx ON iam.audit_log (subject_user_id, at DESC) WHERE subject_user_id IS NOT NULL;
CREATE INDEX audit_txid_idx    ON iam.audit_log (txid);
CREATE INDEX audit_trace_idx   ON iam.audit_log (trace_id) WHERE trace_id IS NOT NULL;
-- Tenant-scoped views:  WHERE scope_paths <@ '<my subtree path>'::ltree
CREATE INDEX audit_scope_gist  ON iam.audit_log USING gist (scope_paths);

-- ---------------------------------------------------------------------
-- Immutability
-- ---------------------------------------------------------------------

CREATE FUNCTION iam.forbid_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'iam.% is append-only', TG_TABLE_NAME;
END $$;

CREATE TRIGGER audit_log_no_update
  BEFORE UPDATE OR DELETE ON iam.audit_log
  FOR EACH ROW EXECUTE FUNCTION iam.forbid_mutation();
CREATE TRIGGER audit_log_no_truncate
  BEFORE TRUNCATE ON iam.audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION iam.forbid_mutation();

-- ---------------------------------------------------------------------
-- Transaction context
-- ---------------------------------------------------------------------

-- Read one context value. Unset and empty both read as NULL.
CREATE FUNCTION iam.audit_ctx(p_name text) RETURNS text
LANGUAGE sql STABLE AS $$
  SELECT NULLIF(current_setting('app.' || p_name, true), '')
$$;

-- Called by the writer at the start of every transaction. Settings are local to the
-- transaction (set_config(..., true)), so they vanish on commit/rollback and cannot leak
-- between requests on a pooled connection. One static statement, so it stays prepared.
CREATE FUNCTION iam.audit_set_context(
  p_actor          text,
  p_on_behalf_of   text DEFAULT NULL,
  p_authorized_via text DEFAULT NULL,
  p_action         text DEFAULT NULL,
  p_reason         text DEFAULT NULL,
  p_trace_id       text DEFAULT NULL,
  p_request_id     text DEFAULT NULL,
  p_session_id     text DEFAULT NULL,
  p_source_ip      text DEFAULT NULL,
  p_user_agent     text DEFAULT NULL,
  p_channel        text DEFAULT NULL
) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
  IF p_actor IS NULL OR p_actor = '' THEN
    RAISE EXCEPTION 'audit actor is required (a user uuid, or ''system'')';
  END IF;
  -- Fail here, at the start of the transaction, rather than at the first write.
  IF p_actor <> 'system' THEN PERFORM p_actor::uuid; END IF;
  IF p_on_behalf_of   IS NOT NULL AND p_on_behalf_of   <> '' THEN PERFORM p_on_behalf_of::uuid;   END IF;
  IF p_authorized_via IS NOT NULL AND p_authorized_via <> '' THEN PERFORM p_authorized_via::uuid; END IF;

  PERFORM set_config('app.actor_id',       p_actor,                         true),
          set_config('app.on_behalf_of',   COALESCE(p_on_behalf_of,   ''),  true),
          set_config('app.authorized_via', COALESCE(p_authorized_via, ''),  true),
          set_config('app.action',         COALESCE(p_action,         ''),  true),
          set_config('app.reason',         COALESCE(p_reason,         ''),  true),
          set_config('app.trace_id',       COALESCE(p_trace_id,       ''),  true),
          set_config('app.request_id',     COALESCE(p_request_id,     ''),  true),
          set_config('app.session_id',     COALESCE(p_session_id,     ''),  true),
          set_config('app.source_ip',      COALESCE(p_source_ip,      ''),  true),
          set_config('app.user_agent',     COALESCE(p_user_agent,     ''),  true),
          set_config('app.channel',        COALESCE(p_channel,        ''),  true);
END $$;

-- ---------------------------------------------------------------------
-- The trigger function (one for all four tables; TG_ARGV[0] = target type)
--
-- SECURITY DEFINER with a pinned search_path: it runs as the migration owner, which is
-- why resource_manager needs no INSERT privilege on audit_log.
-- ---------------------------------------------------------------------

CREATE FUNCTION iam.audit_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = iam, public, pg_temp AS $$
DECLARE
  tbl       text  := TG_ARGV[0];
  actor     text  := iam.audit_ctx('actor_id');
  oj        jsonb;
  nj        jsonb;
  r         jsonb;
  chg       jsonb;
  subject   uuid;
  old_scope uuid;
  new_scope uuid;
  paths     ltree[] := '{}';
  np        ltree;
  act       text;
BEGIN
  IF actor IS NULL THEN
    RAISE EXCEPTION 'audit context not set: call iam.audit_set_context() first (% on iam.%)',
      TG_OP, TG_TABLE_NAME;
  END IF;

  IF TG_OP <> 'DELETE' THEN nj := to_jsonb(NEW); END IF;
  IF TG_OP <> 'INSERT' THEN oj := to_jsonb(OLD); END IF;
  r := COALESCE(nj, oj);

  -- The change itself.
  IF TG_OP = 'INSERT' THEN
    chg := nj;
  ELSIF TG_OP = 'DELETE' THEN
    chg := oj;
  ELSE
    SELECT jsonb_object_agg(n.key, jsonb_build_object('old', o.value, 'new', n.value))
      INTO chg
      FROM jsonb_each(nj) n
      JOIN jsonb_each(oj) o USING (key)
     WHERE n.value IS DISTINCT FROM o.value;
    IF chg IS NULL THEN
      RETURN NULL;                       -- no-op update, nothing to record
    END IF;
  END IF;

  -- Whose access or identity this affects.
  subject := CASE tbl
               WHEN 'user'  THEN (r ->> 'id')::uuid
               WHEN 'grant' THEN (r ->> 'user_id')::uuid
             END;

  -- Which node(s) the change sits under.
  IF tbl = 'node' THEN
    new_scope := (nj ->> 'id')::uuid;
    old_scope := (oj ->> 'id')::uuid;
    IF TG_OP = 'INSERT' THEN
      paths := ARRAY[(nj ->> 'path')::ltree];
    ELSIF TG_OP = 'DELETE' THEN
      paths := ARRAY[(oj ->> 'path')::ltree];
    ELSE
      paths := ARRAY[(oj ->> 'path')::ltree];
      -- move_node() reparents first and rewrites paths in a second statement, so at this
      -- point NEW.path is still the OLD path. Derive the new one from the new parent.
      IF nj ->> 'parent_id' IS DISTINCT FROM oj ->> 'parent_id' THEN
        SELECT p.path || text2ltree(replace(nj ->> 'id', '-', '_'))
          INTO np
          FROM iam.nodes p
         WHERE p.id = (nj ->> 'parent_id')::uuid;
        IF np IS NOT NULL THEN paths := paths || np; END IF;
      END IF;
    END IF;
  ELSE
    new_scope := CASE tbl WHEN 'user' THEN (nj ->> 'home_node_id')::uuid ELSE (nj ->> 'node_id')::uuid END;
    old_scope := CASE tbl WHEN 'user' THEN (oj ->> 'home_node_id')::uuid ELSE (oj ->> 'node_id')::uuid END;
    SELECT COALESCE(array_agg(DISTINCT n.path), '{}')
      INTO paths
      FROM iam.nodes n
     WHERE n.id IN (new_scope, old_scope);
  END IF;

  -- Intent label: the application's override wins, otherwise derive it from the diff.
  act := COALESCE(
    iam.audit_ctx('action'),
    CASE
      WHEN TG_OP = 'INSERT' THEN tbl || '.create'
      WHEN TG_OP = 'DELETE' THEN tbl || '.delete'
      WHEN tbl = 'grant'  AND chg #>> '{revoked_at,new}' IS NOT NULL THEN 'grant.revoke'
      WHEN tbl = 'user'   AND chg ? 'status'    THEN 'user.status'
      WHEN tbl = 'node'   AND chg ? 'parent_id' THEN 'node.move'
      WHEN tbl = 'device' AND chg ? 'node_id'   THEN 'device.move'
      ELSE tbl || '.update'
    END);

  INSERT INTO iam.audit_log (
    actor_id, action, op, target_type, target_id, changes,
    subject_user_id, scope_node_id, scope_paths,
    on_behalf_of, authorized_via, reason,
    trace_id, request_id, session_id, source_ip, user_agent, channel)
  VALUES (
    CASE WHEN actor = 'system' THEN NULL ELSE actor::uuid END,
    act,
    left(TG_OP, 1),
    tbl,
    COALESCE(r ->> 'id', r ->> 'device_id'),
    chg,
    subject,
    COALESCE(new_scope, old_scope),
    paths,
    iam.audit_ctx('on_behalf_of')::uuid,
    iam.audit_ctx('authorized_via')::uuid,
    iam.audit_ctx('reason'),
    iam.audit_ctx('trace_id'),
    iam.audit_ctx('request_id'),
    iam.audit_ctx('session_id'),
    iam.audit_ctx('source_ip'),
    iam.audit_ctx('user_agent'),
    iam.audit_ctx('channel'));

  RETURN NULL;
END $$;

-- ---------------------------------------------------------------------
-- Triggers
-- ---------------------------------------------------------------------

-- Nodes: create, delete, and edits to the columns that matter. The path rewrite of
-- descendants touches only `path`, so a subtree move yields one row for the moved root.
CREATE TRIGGER nodes_audit
  AFTER INSERT OR DELETE OR UPDATE OF parent_id, name, tags, keycloak_org_id ON iam.nodes
  FOR EACH ROW EXECUTE FUNCTION iam.audit_change('node');
CREATE TRIGGER users_audit
  AFTER INSERT OR UPDATE OR DELETE ON iam.users
  FOR EACH ROW EXECUTE FUNCTION iam.audit_change('user');
CREATE TRIGGER devices_audit
  AFTER INSERT OR UPDATE OR DELETE ON iam.devices
  FOR EACH ROW EXECUTE FUNCTION iam.audit_change('device');
CREATE TRIGGER grants_audit
  AFTER INSERT OR UPDATE OR DELETE ON iam.grants
  FOR EACH ROW EXECUTE FUNCTION iam.audit_change('grant');

-- ---------------------------------------------------------------------
-- Privileges: the writer reads the log and sets context; only the trigger writes to it.
-- ---------------------------------------------------------------------

REVOKE ALL ON FUNCTION iam.audit_change()   FROM PUBLIC;
REVOKE ALL ON FUNCTION iam.audit_ctx(text)  FROM PUBLIC;
REVOKE ALL ON FUNCTION iam.audit_set_context(
  text, text, text, text, text, text, text, text, text, text, text) FROM PUBLIC;

GRANT SELECT ON iam.audit_log TO resource_manager;
GRANT EXECUTE ON FUNCTION iam.audit_ctx(text) TO resource_manager;
GRANT EXECUTE ON FUNCTION iam.audit_set_context(
  text, text, text, text, text, text, text, text, text, text, text) TO resource_manager;
