ALTER TABLE mesh_groups ADD COLUMN topology TEXT NOT NULL DEFAULT 'full' CHECK (topology IN ('full', 'bipartite'));
ALTER TABLE mesh_group_memberships ADD COLUMN mesh_group TEXT CHECK (mesh_group IN ('a', 'b'));
ALTER TABLE invites ADD COLUMN mesh_group TEXT CHECK (mesh_group IS NULL OR (mesh_group IN ('a', 'b') AND override_join_mesh IS NOT NULL AND override_join_mesh > 0));
