-- =====================================================================
-- 1 of 3: private schema (IAM v1, minimal)
--
--   iam   private tables, written ONLY by the IAM resource manager (role resource_manager)
--
-- Followed by:
--   2: iam_api_v1 public read contract (role iam_reader)
--   3: change notifications (triggers on the tables below)
--
-- Apply as a dedicated owner role (not a superuser, not the writer). Postgres 13+.
-- Creating the group role needs CREATEROLE once; otherwise create it beforehand.
-- Ops step, outside these migrations (one login role per service):
--   CREATE ROLE iam_admin_svc LOGIN PASSWORD '...' IN ROLE resource_manager;
--
-- Rules
--   * One kind of grant: (user, node, role). It covers the node's whole subtree, never
--     upward. Additive only (no deny): effective access = union of grants.
--   * Fine-grained access uses the tree: put a grower's stations under a leaf node and
--     grant the grower on that leaf. A device belongs to exactly one node.
--   * Tags describe, they never authorise.
--   * nodes.path (ltree) is maintained by trigger / move_node(); never set it by hand.
-- =====================================================================

CREATE EXTENSION IF NOT EXISTS ltree;   -- installs into `public`

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'resource_manager') THEN
    CREATE ROLE resource_manager NOLOGIN;
  END IF;
END $$;

CREATE SCHEMA iam;

-- ---------------------------------------------------------------------
-- Private tables
-- ---------------------------------------------------------------------

CREATE TABLE iam.nodes (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  parent_id       uuid REFERENCES iam.nodes(id),     -- NULL = a root
  path            ltree NOT NULL UNIQUE,             -- built from ids, never names
  name            text NOT NULL,
  keycloak_org_id text UNIQUE,                       -- non-null = tenant (org) boundary
  created_at      timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT nodes_max_depth CHECK (nlevel(path) <= 12)
);
CREATE INDEX nodes_path_gist  ON iam.nodes USING gist (path);
CREATE INDEX nodes_parent_idx ON iam.nodes (parent_id);

CREATE TYPE iam.user_status AS ENUM ('pending', 'active', 'disabled');

CREATE TABLE iam.users (
  id           text PRIMARY KEY NOT NULL UNIQUE, -- the Keycloak user id (token `sub`), assigned by Keycloak
  email        text NOT NULL,
  status       iam.user_status NOT NULL DEFAULT 'pending',
  home_node_id uuid REFERENCES iam.nodes(id),
  created_at   timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT active_users_have_a_home
    CHECK (status <> 'active' OR home_node_id IS NOT NULL)
);

CREATE INDEX users_pending_idx ON iam.users (id) WHERE status = 'pending';

-- Placement only. A device with no row here is reachable by nobody.
CREATE TABLE iam.devices (
  device_id  text PRIMARY KEY,
  node_id    uuid NOT NULL REFERENCES iam.nodes(id),
  name       text,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX devices_node_idx ON iam.devices (node_id);

CREATE TABLE iam.grants (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id    text NOT NULL REFERENCES iam.users(id), -- the Keycloak user id (token `sub`), assigned by Keycloak
  node_id    uuid NOT NULL REFERENCES iam.nodes(id),
  role       text NOT NULL CHECK (role IN ('admin', 'manager', 'member')),
  granted_by text REFERENCES iam.users(id),-- NULL = system / bootstrap
  granted_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz,
  revoked_at timestamptz                             -- soft revoke
);
-- Grants: one active grant per (user, node); the node must be at/below the home node
-- ---------------------------------------------------------------------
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
-- Tree maintenance
-- ---------------------------------------------------------------------

CREATE FUNCTION iam.nodes_set_path() RETURNS trigger
LANGUAGE plpgsql
SET search_path = iam, public, pg_temp AS $$
DECLARE
  parent_path ltree;
  lbl text := replace(NEW.id::text, '-', '_');
BEGIN
  IF NEW.parent_id IS NULL THEN
    NEW.path := text2ltree(lbl);
  ELSE
    SELECT path INTO parent_path FROM nodes WHERE id = NEW.parent_id;
    IF parent_path IS NULL THEN
      RAISE EXCEPTION 'parent node % not found', NEW.parent_id;
    END IF;
    NEW.path := parent_path || text2ltree(lbl);
  END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER nodes_set_path_trg
  BEFORE INSERT ON iam.nodes
  FOR EACH ROW EXECUTE FUNCTION iam.nodes_set_path();

-- Reparent a node and its whole subtree. Call inside the writer's transaction.
CREATE FUNCTION iam.move_node(p_node uuid, p_new_parent uuid) RETURNS void
LANGUAGE plpgsql
SET search_path = iam, public, pg_temp AS $$
DECLARE
  old_path ltree;
  new_parent_path ltree;
BEGIN
  SELECT path INTO old_path        FROM nodes WHERE id = p_node       FOR UPDATE;
  SELECT path INTO new_parent_path FROM nodes WHERE id = p_new_parent FOR UPDATE;
  IF old_path IS NULL OR new_parent_path IS NULL THEN
    RAISE EXCEPTION 'node or new parent not found';
  END IF;
  IF new_parent_path <@ old_path THEN
    RAISE EXCEPTION 'cannot move a node into its own subtree';
  END IF;
  UPDATE nodes SET parent_id = p_new_parent WHERE id = p_node;
  UPDATE nodes
     SET path = new_parent_path || subpath(path, nlevel(old_path) - 1)
   WHERE path <@ old_path;
END $$;
COMMENT ON FUNCTION iam.move_node(uuid, uuid) IS
  'Not exposed by any API. No downward-only guard: hierarchies only grow downward; mergers and mid-hierarchy inserts are out of scope.';

-- ---------------------------------------------------------------------
-- Privileges: the writer gets the private tables only.
-- (New schemas grant nothing to PUBLIC, so no revokes are needed.)
-- ---------------------------------------------------------------------

GRANT USAGE ON SCHEMA iam TO resource_manager;
GRANT SELECT, INSERT, UPDATE, DELETE ON iam.nodes   TO resource_manager;
GRANT SELECT, INSERT, UPDATE         ON iam.users   TO resource_manager;   -- disable users, don't delete
GRANT SELECT, INSERT, UPDATE, DELETE ON iam.devices TO resource_manager;
GRANT SELECT, INSERT, UPDATE         ON iam.grants  TO resource_manager;   -- soft revoke, no delete
GRANT EXECUTE ON FUNCTION iam.move_node(uuid, uuid) TO resource_manager;
