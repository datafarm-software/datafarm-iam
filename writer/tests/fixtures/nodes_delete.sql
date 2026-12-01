-- Delete scenarios for iam.nodes, hung under ClientB in the base tree. Every node below
-- is blocked from deletion by exactly one thing, so a test can assert which foreign key
-- stopped the delete.
--
-- NOT self-contained: load it after the base fixtures. It hangs everything under ClientB,
-- which the base fixtures leave with no devices, grants or users of its own:
--   #[sqlx::test(fixtures("nodes", "users", "grants", "devices", "node_deletions"))]
--
-- Needs from the base fixtures:
--   node   ...0004  ClientB
--   users  BOB (...0002) and DF_USER (...0001), for the grant and its granted_by
--
-- Tree (all under ClientB, depth 4-5):
--
--   ClientB
--   |- ...0011  blocked by a CHILD   (has the child ...0012)
--   |    `- ...0012  empty, deletable once ...0011 is out of the way
--   |- ...0013  blocked by a DEVICE  (dev-del-1)
--   |- ...0014  blocked by a GRANT   (BOB, member)
--   |- ...0015  blocked by a USER    (homed there)
--   `- ...0016  control: nothing attached, deletes cleanly

  -- ---------------------------------------------------------------- nodes
  SELECT set_config('app.actor_id', 'system', true);
-- Parents are inserted before children: the path trigger looks the parent up.
  INSERT INTO iam.nodes (id, parent_id, name) VALUES
    ('00000000-0000-0000-0000-000000000011','00000000-0000-0000-0000-000000000004', 'DelBlockedByChild'),
    ('00000000-0000-0000-0000-000000000013','00000000-0000-0000-0000-000000000004', 'DelBlockedByDevice'),
    ('00000000-0000-0000-0000-000000000014','00000000-0000-0000-0000-000000000004', 'DelBlockedByGrant'),
    ('00000000-0000-0000-0000-000000000015','00000000-0000-0000-0000-000000000004', 'DelBlockedByUser'),
    ('00000000-0000-0000-0000-000000000016','00000000-0000-0000-0000-000000000004', 'DelEmpty');

  INSERT INTO iam.nodes (id, parent_id, name) VALUES
    ('00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000011', 'DelChild');

  -- --------------------------------------------------------------- devices
  INSERT INTO iam.devices (device_id, node_id) VALUES
    ('dev-del-1', '00000000-0000-0000-0000-000000000013');

  -- ----------------------------------------------------------------- users
  -- Homed on ...0015. No grants, so the home node is its only attachment.
  INSERT INTO iam.users (id, keycloak_sub, email, home_node_id) VALUES
    ('10000000-0000-0000-0000-000000000004','seed-sub-homed',
        'homed@clientb.com', '00000000-0000-0000-0000-000000000015');

  -- ---------------------------------------------------------------- grants
  -- BOB's home is CompanyA, so this grant is the only thing attached to ...0014.
  INSERT INTO iam.grants (user_id, node_id, role, granted_by, expires_at) VALUES
    ('10000000-0000-0000-0000-000000000002', '00000000-0000-0000-0000-000000000014',
        'member', '10000000-0000-0000-0000-000000000001', NULL);
