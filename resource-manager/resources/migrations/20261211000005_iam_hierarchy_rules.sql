-- =====================================================================
-- 5: hierarchy rules
--
--   * nodes.tags is gone (team/area are nodes now).
--   * audit_log records the OAuth client (azp) instead of on_behalf_of.
--   * one active grant per (user, node); a device resolves to a single highest role.
--   * a grant must sit at or below the user's home node (access flows only downward).
--   * deeper trees allowed (12 levels).
--   * iam_api_v1.user_context reports state (active|pending|disabled); minor bump to 1.1.
--
-- iam.move_node() is deliberately NOT exposed by any API and has no downward-only
-- guard: hierarchies only grow downward, mergers and mid-hierarchy inserts are out
-- of scope.
-- =====================================================================

-- ---------------------------------------------------------------------
-- nodes.tags
-- ---------------------------------------------------------------------

DROP TRIGGER nodes_audit ON iam.nodes;
ALTER TABLE iam.nodes DROP COLUMN tags;
CREATE TRIGGER nodes_audit
  AFTER INSERT OR DELETE OR UPDATE OF parent_id, name, keycloak_org_id ON iam.nodes
  FOR EACH ROW EXECUTE FUNCTION iam.audit_change('node');

ALTER TABLE iam.nodes DROP CONSTRAINT nodes_max_depth;
ALTER TABLE iam.nodes ADD CONSTRAINT nodes_max_depth CHECK (nlevel(path) <= 12);

COMMENT ON FUNCTION iam.move_node(uuid, uuid) IS
  'Not exposed by any API. No downward-only guard: hierarchies only grow downward; mergers and mid-hierarchy inserts are out of scope.';

-- ---------------------------------------------------------------------
-- Audit: azp replaces on_behalf_of
-- ---------------------------------------------------------------------

ALTER TABLE iam.audit_log DROP COLUMN on_behalf_of;
ALTER TABLE iam.audit_log ADD COLUMN azp text;   -- OAuth client the request came through

DROP FUNCTION iam.audit_set_context(
  text, text, text, text, text, text, text, text, text, text, text);

CREATE FUNCTION iam.audit_set_context(
  p_actor          text,
  p_azp            text DEFAULT NULL,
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
  IF p_actor <> 'system' THEN PERFORM p_actor; END IF;
  IF p_authorized_via IS NOT NULL AND p_authorized_via <> '' THEN PERFORM p_authorized_via::uuid; END IF;

  PERFORM set_config('app.actor_id',       p_actor,                         true),
          set_config('app.azp',            COALESCE(p_azp,            ''),  true),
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

REVOKE ALL ON FUNCTION iam.audit_set_context(
  text, text, text, text, text, text, text, text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iam.audit_set_context(
  text, text, text, text, text, text, text, text, text, text, text) TO resource_manager;

CREATE OR REPLACE FUNCTION iam.audit_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = iam, public, pg_temp AS $$
DECLARE
  tbl       text  := TG_ARGV[0];
  actor     text  := iam.audit_ctx('actor_id');
  oj        jsonb;
  nj        jsonb;
  r         jsonb;
  chg       jsonb;
  subject   text;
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
               WHEN 'user'  THEN r ->> 'id'
               WHEN 'grant' THEN r ->> 'user_id'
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
    azp, authorized_via, reason,
    trace_id, request_id, session_id, source_ip, user_agent, channel)
  VALUES (
    CASE WHEN actor = 'system' THEN NULL ELSE actor END,
    act,
    left(TG_OP, 1),
    tbl,
    COALESCE(r ->> 'id', r ->> 'device_id'),
    chg,
    subject,
    COALESCE(new_scope, old_scope),
    paths,
    iam.audit_ctx('azp'),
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
-- Grants: one active grant per (user, node); the node must be at/below the home node
-- ---------------------------------------------------------------------

DROP INDEX iam.grants_active_uq;
CREATE UNIQUE INDEX grants_active_uq
  ON iam.grants (user_id, node_id) WHERE revoked_at IS NULL;

CREATE FUNCTION iam.grants_check_below_home() RETURNS trigger
LANGUAGE plpgsql
SET search_path = iam, public, pg_temp AS $$
DECLARE
  home_path ltree;
  node_path ltree;
BEGIN
  -- Unknown user or node: let the foreign keys report it (maps to NotFound).
  IF NOT EXISTS (SELECT 1 FROM users WHERE id = NEW.user_id)
     OR NOT EXISTS (SELECT 1 FROM nodes WHERE id = NEW.node_id) THEN
    RETURN NEW;
  END IF;
  SELECT hn.path INTO home_path
    FROM users u JOIN nodes hn ON hn.id = u.home_node_id
   WHERE u.id = NEW.user_id;
  IF home_path IS NULL THEN
    RAISE EXCEPTION 'user % has no home node; cannot hold grants', NEW.user_id
      USING ERRCODE = 'check_violation';
  END IF;
  SELECT path INTO node_path FROM nodes WHERE id = NEW.node_id;
  IF NOT (node_path <@ home_path) THEN
    RAISE EXCEPTION 'grant node must be at or below the user''s home node (access flows only downward)'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER grants_below_home
  BEFORE INSERT OR UPDATE OF user_id, node_id ON iam.grants
  FOR EACH ROW EXECUTE FUNCTION iam.grants_check_below_home();

-- ---------------------------------------------------------------------
-- Contract v1.1: single highest role, user_context state
-- ---------------------------------------------------------------------

CREATE OR REPLACE VIEW iam_api_v1.meta AS
  SELECT 1 AS major, 1 AS minor;

-- Highest role the user holds on one device. Zero rows = no access.
CREATE OR REPLACE FUNCTION iam_api_v1.roles_on_device(p_user text, p_device text)
RETURNS SETOF text
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = iam, public, pg_temp AS $$
  SELECT g.role
    FROM devices d
    JOIN nodes dn ON dn.id = d.node_id
    JOIN grants g ON g.user_id = p_user
                 AND g.revoked_at IS NULL
                 AND (g.expires_at IS NULL OR g.expires_at > now())
    JOIN nodes gn ON gn.id = g.node_id AND gn.path @> dn.path
    JOIN users u  ON u.id = g.user_id AND u.status = 'active'
   WHERE d.device_id = p_device
   ORDER BY CASE g.role WHEN 'admin' THEN 1 WHEN 'manager' THEN 2 ELSE 3 END
   LIMIT 1
$$;

-- Every reachable device with the single highest role.
CREATE OR REPLACE FUNCTION iam_api_v1.accessible_devices(p_user text)
RETURNS TABLE (device_id text, role text)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = iam, public, pg_temp AS $$
  SELECT DISTINCT ON (d.device_id) d.device_id, g.role
    FROM grants g
    JOIN nodes gn  ON gn.id = g.node_id
    JOIN nodes dn  ON dn.path <@ gn.path
    JOIN devices d ON d.node_id = dn.id
    JOIN users u   ON u.id = g.user_id AND u.status = 'active'
   WHERE g.user_id = p_user
     AND g.revoked_at IS NULL
     AND (g.expires_at IS NULL OR g.expires_at > now())
   ORDER BY d.device_id,
            CASE g.role WHEN 'admin' THEN 1 WHEN 'manager' THEN 2 ELSE 3 END
$$;

-- state: active | pending | disabled. Zero rows = unknown subject.
DROP FUNCTION iam_api_v1.user_context(text);
CREATE FUNCTION iam_api_v1.user_context(p_sub text)
RETURNS TABLE (user_id text, state text, home_node_id uuid, home_org_id text)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = iam, public, pg_temp AS $$
  SELECT u.id,
         u.status,
         u.home_node_id,
         (SELECT o.keycloak_org_id
            FROM nodes o
           WHERE o.path @> hn.path AND o.keycloak_org_id IS NOT NULL
           ORDER BY nlevel(o.path) DESC
           LIMIT 1)
    FROM users u
    LEFT JOIN nodes hn ON hn.id = u.home_node_id
   WHERE u.id = p_sub
$$;
GRANT EXECUTE ON FUNCTION iam_api_v1.user_context(text) TO iam_reader;
