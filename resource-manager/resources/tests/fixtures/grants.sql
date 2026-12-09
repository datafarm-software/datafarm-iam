  SELECT set_config('app.actor_id', 'system', true);
  INSERT INTO iam.grants (user_id, node_id, role, granted_by, expires_at) VALUES
    ('seed-user-df', '00000000-0000-0000-0000-000000000001',
        'admin', NULL, NULL),
    ('f:seed-ldap:bob', '00000000-0000-0000-0000-000000000002',
        'admin', 'seed-user-df', NULL),
    ('seed-user-tom', '00000000-0000-0000-0000-000000000003',
        'manager', 'seed-user-df', NULL);
