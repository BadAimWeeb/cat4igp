DELETE FROM application_kv WHERE key IN (SELECT 'l2tp_active/' || tunnel_id FROM mesh_l2tp_links WHERE version = 3);
DELETE FROM l2tpv2_tunnels WHERE id IN (SELECT tunnel_id FROM mesh_l2tp_links WHERE version = 2);
DELETE FROM l2tpv3_tunnels WHERE id IN (SELECT tunnel_id FROM mesh_l2tp_links WHERE version = 3);
DROP TRIGGER mesh_l2tp_v2_delete;
DROP TRIGGER mesh_l2tp_v3_delete;
DROP TABLE mesh_l2tp_links;
DROP TRIGGER mesh_l2tp_policy_delete;
DROP TABLE mesh_l2tp_policy;
