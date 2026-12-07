  SELECT set_config('app.actor_id', 'system', true);
  INSERT INTO iam.devices (device_id, node_id) VALUES
    ('dev-1001', '00000000-0000-0000-0000-000000000003');

