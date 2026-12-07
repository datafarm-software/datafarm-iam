  SELECT set_config('app.actor_id', 'system', true);
  INSERT INTO iam.users (id, keycloak_sub, email, home_node_id) VALUES
    ('10000000-0000-0000-0000-000000000001','seed-sub-df',
        'df@datafarm.co.za', '00000000-0000-0000-0000-000000000001');
  INSERT INTO iam.users (id, keycloak_sub, email, home_node_id) VALUES
    ('10000000-0000-0000-0000-000000000002','seed-sub-bob',
        'bob@companya.com', '00000000-0000-0000-0000-000000000002');
  INSERT INTO iam.users (id, keycloak_sub, email, home_node_id) VALUES
    ('10000000-0000-0000-0000-000000000003','seed-sub-tom',
        'tom@clienta.com','00000000-0000-0000-0000-000000000003' );
  INSERT INTO iam.users (id, keycloak_sub, email, home_node_id) VALUES
    ('10000000-0000-0000-0000-000000000009','seed-sub-unassigned',
        'user@unassigned.com', '00000000-0000-0000-0000-000000000001');
