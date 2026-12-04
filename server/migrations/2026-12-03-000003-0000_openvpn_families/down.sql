CREATE TEMP TABLE openvpn_family_downgrade (compatible INTEGER CHECK (compatible = 1));
INSERT INTO openvpn_family_downgrade SELECT NOT EXISTS (SELECT 1 FROM mesh_openvpn_policy WHERE family<>'both')
    AND NOT EXISTS (SELECT 1 FROM mesh_openvpn_links GROUP BY peer_a,peer_b HAVING count(*) > 1);
DROP TABLE openvpn_family_downgrade;
ALTER TABLE mesh_openvpn_policy DROP COLUMN family;

DROP TRIGGER mesh_openvpn_link_deleted;
DROP TABLE mesh_openvpn_failed_endpoints;
DROP INDEX mesh_openvpn_links_peer_b;
ALTER TABLE mesh_openvpn_links RENAME TO mesh_openvpn_links_dual;
CREATE TABLE mesh_openvpn_links (
    peer_a INTEGER NOT NULL,
    peer_b INTEGER NOT NULL,
    tunnel_id INTEGER NOT NULL UNIQUE,
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    CHECK (peer_a < peer_b),
    PRIMARY KEY (peer_a, peer_b)
);
INSERT INTO mesh_openvpn_links(peer_a,peer_b,tunnel_id,active)
SELECT peer_a,peer_b,tunnel_id,active FROM mesh_openvpn_links_dual;
DROP TABLE mesh_openvpn_links_dual;
CREATE INDEX mesh_openvpn_links_peer_b ON mesh_openvpn_links(peer_b);
CREATE TRIGGER mesh_openvpn_link_deleted AFTER DELETE ON openvpn_tunnels BEGIN
    DELETE FROM mesh_openvpn_links WHERE tunnel_id = OLD.id;
END;
