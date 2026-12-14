-- =====================================================================
-- 5: hierarchy rules
--
--   * deeper trees allowed (12 levels).
--   * iam_api_v1.user_context reports state (active|pending|disabled); minor bump to 1.1.
--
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
