CREATE TABLE mesh_openvpn_policy (mesh_id INTEGER PRIMARY KEY);
CREATE TABLE mesh_openvpn_links (
    peer_a INTEGER NOT NULL,
    peer_b INTEGER NOT NULL,
    tunnel_id INTEGER NOT NULL UNIQUE,
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    CHECK (peer_a < peer_b),
    PRIMARY KEY (peer_a, peer_b)
);
CREATE INDEX mesh_openvpn_links_peer_b ON mesh_openvpn_links(peer_b);
CREATE TRIGGER mesh_openvpn_link_deleted AFTER DELETE ON openvpn_tunnels BEGIN
    DELETE FROM mesh_openvpn_links WHERE tunnel_id = OLD.id;
END;
