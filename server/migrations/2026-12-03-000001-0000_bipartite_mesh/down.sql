-- Downgrading must not reinterpret an A/B mesh as a full mesh.
CREATE TEMP TABLE bipartite_downgrade_guard (empty INTEGER CHECK (empty = 1));
INSERT INTO bipartite_downgrade_guard SELECT NOT EXISTS (SELECT 1 FROM mesh_groups WHERE topology = 'bipartite');
DROP TABLE bipartite_downgrade_guard;
ALTER TABLE invites DROP COLUMN mesh_group;
ALTER TABLE mesh_group_memberships DROP COLUMN mesh_group;
ALTER TABLE mesh_groups DROP COLUMN topology;
