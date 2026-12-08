SELECT set_config('app.actor_id', 'system', true);
  -- id is the Keycloak user id (token `sub`). Bob uses the composite form
  -- Keycloak gives federated (LDAP) users.
  INSERT INTO iam.users (id, email, status, home_node_id) VALUES
    ('seed-user-df', 'df@datafarm.co.za', 'active',
        '00000000-0000-0000-0000-000000000001');
  INSERT INTO iam.users (id, email, status, home_node_id) VALUES
    ('f:seed-ldap:bob', 'bob@companya.com', 'active',
        '00000000-0000-0000-0000-000000000002');
  INSERT INTO iam.users (id, email, status, home_node_id) VALUES
    ('seed-user-tom', 'tom@clienta.com', 'active',
        '00000000-0000-0000-0000-000000000003');
  -- Active and homed at DataFarm, but holds no grants.
  INSERT INTO iam.users (id, email, status, home_node_id) VALUES
    ('seed-user-unassigned', 'user@unassigned.com', 'active',
        '00000000-0000-0000-0000-000000000001');
  -- Pending: exists in Keycloak, not yet placed in the node tree.
  INSERT INTO iam.users (id, email, status, home_node_id) VALUES
    ('seed-user-pending', 'pending@datafarm.co.za', 'pending', NULL);
