CREATE TABLE mesh_l2tp_policy (
    mesh_id INTEGER NOT NULL REFERENCES mesh_groups(id) ON DELETE CASCADE,
    version INTEGER NOT NULL CHECK (version IN (2, 3)),
    mtu INTEGER CHECK (mtu IS NULL OR (typeof(mtu) = 'integer' AND
        ((version = 2 AND mtu BETWEEN 1280 AND 65000) OR (version = 3 AND mtu BETWEEN 576 AND 65477)))),
    PRIMARY KEY (mesh_id, version)
);
CREATE TRIGGER mesh_l2tp_policy_delete AFTER DELETE ON mesh_groups
BEGIN DELETE FROM mesh_l2tp_policy WHERE mesh_id = OLD.id; END;

CREATE TABLE mesh_l2tp_links (
    parent_id INTEGER NOT NULL,
    version INTEGER NOT NULL CHECK (version IN (2, 3)),
    tunnel_id INTEGER NOT NULL UNIQUE,
    PRIMARY KEY (parent_id, version)
);

CREATE TRIGGER mesh_l2tp_v2_delete AFTER DELETE ON l2tpv2_tunnels
BEGIN DELETE FROM mesh_l2tp_links WHERE tunnel_id = OLD.id; END;
CREATE TRIGGER mesh_l2tp_v3_delete AFTER DELETE ON l2tpv3_tunnels
BEGIN DELETE FROM mesh_l2tp_links WHERE tunnel_id = OLD.id; END;
