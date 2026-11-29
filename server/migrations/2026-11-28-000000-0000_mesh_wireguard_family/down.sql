-- Keep provisioned tunnels and revisions: clients may already have accepted them.
ALTER TABLE mesh_groups DROP COLUMN wireguard_family;
