ALTER TABLE mesh_openvpn_policy ADD COLUMN family TEXT NOT NULL DEFAULT 'both' CHECK (family IN ('ipv4','ipv6','both'));

DROP TRIGGER mesh_openvpn_link_deleted;
DROP INDEX mesh_openvpn_links_peer_b;
ALTER TABLE mesh_openvpn_links RENAME TO mesh_openvpn_links_previous;
CREATE TABLE mesh_openvpn_links (
    peer_a INTEGER NOT NULL,
    peer_b INTEGER NOT NULL,
    tunnel_id INTEGER NOT NULL UNIQUE,
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    ipv6 INTEGER NOT NULL CHECK (ipv6 IN (0, 1)),
    stun_tcp INTEGER NOT NULL DEFAULT 0 CHECK (stun_tcp IN (0, 1)),
    CHECK (peer_a < peer_b),
    PRIMARY KEY (peer_a, peer_b, ipv6)
);
INSERT INTO mesh_openvpn_links(peer_a,peer_b,tunnel_id,active,ipv6)
SELECT l.peer_a,l.peer_b,l.tunnel_id,l.active,substr(json_extract(t.configuration,'$.listener_bind'),1,1)='['
FROM mesh_openvpn_links_previous l JOIN openvpn_tunnels t ON t.id=l.tunnel_id;
DROP TABLE mesh_openvpn_links_previous;
CREATE INDEX mesh_openvpn_links_peer_b ON mesh_openvpn_links(peer_b);
CREATE TABLE mesh_openvpn_failed_endpoints (
    tunnel_id INTEGER NOT NULL,
    endpoint TEXT NOT NULL,
    retry_after INTEGER NOT NULL,
    PRIMARY KEY (tunnel_id,endpoint)
);
CREATE TRIGGER mesh_openvpn_link_deleted AFTER DELETE ON openvpn_tunnels BEGIN
    DELETE FROM mesh_openvpn_links WHERE tunnel_id = OLD.id;
    DELETE FROM mesh_openvpn_failed_endpoints WHERE tunnel_id = OLD.id;
END;
