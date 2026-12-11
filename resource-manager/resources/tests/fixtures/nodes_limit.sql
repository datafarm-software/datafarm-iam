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
    VALUES ('00000000-0000-0000-0000-000000000004','00000000-0000-0000-0000-000000000003',
        'SubClient1', 'seed-org-sub-client1');
  INSERT INTO iam.nodes (id, parent_id, name, keycloak_org_id)
    VALUES ('00000000-0000-0000-0000-000000000005','00000000-0000-0000-0000-000000000004',
        'SubClient2', 'seed-org-sub-client2');
  INSERT INTO iam.nodes (id, parent_id, name, keycloak_org_id)
    VALUES ('00000000-0000-0000-0000-000000000006','00000000-0000-0000-0000-000000000005',
        'SubClient3', 'seed-org-sub-client3');
  INSERT INTO iam.nodes (id, parent_id, name, keycloak_org_id)
    VALUES ('00000000-0000-0000-0000-000000000007','00000000-0000-0000-0000-000000000006',
        'SubClient4', 'seed-org-sub-client4');
  INSERT INTO iam.nodes (id, parent_id, name, keycloak_org_id)
    VALUES ('00000000-0000-0000-0000-000000000008','00000000-0000-0000-0000-000000000007',
        'SubClient5', 'seed-org-sub-client5');

  INSERT INTO iam.nodes (id, parent_id, name, keycloak_org_id)
    VALUES ('00000000-0000-0000-0000-000000000009','00000000-0000-0000-0000-000000000008',
        'SubClient6', 'seed-org-sub-client6');
  INSERT INTO iam.nodes (id, parent_id, name, keycloak_org_id)
    VALUES ('00000000-0000-0000-0000-000000000010','00000000-0000-0000-0000-000000000009',
        'SubClient7', 'seed-org-sub-client7');
  INSERT INTO iam.nodes (id, parent_id, name, keycloak_org_id)
    VALUES ('00000000-0000-0000-0000-000000000011','00000000-0000-0000-0000-000000000010',
        'SubClient8', 'seed-org-sub-client8');
  INSERT INTO iam.nodes (id, parent_id, name, keycloak_org_id)
    VALUES ('00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000011',
        'SubClient9', 'seed-org-sub-client9');