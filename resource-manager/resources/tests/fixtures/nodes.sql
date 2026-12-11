  SELECT set_config('app.actor_id', 'system', true);
  INSERT INTO iam.nodes (id, parent_id, name)
    VALUES ('00000000-0000-0000-0000-000000000001', NULL, 'DataFarm');

  INSERT INTO iam.nodes (id, parent_id, name, keycloak_org_id)
    VALUES ('00000000-0000-0000-0000-000000000002','00000000-0000-0000-0000-000000000001',
        'CompanyA', 'seed-org-companya');

  INSERT INTO iam.nodes (id, parent_id, name, keycloak_org_id)
    VALUES ('00000000-0000-0000-0000-000000000003','00000000-0000-0000-0000-000000000002',
        'ClientA', 'seed-org-clienta');
  INSERT INTO iam.nodes (id, parent_id, name, keycloak_org_id)
    VALUES ('00000000-0000-0000-0000-000000000004','00000000-0000-0000-0000-000000000002',
        'ClientB', 'seed-org-clientb');
