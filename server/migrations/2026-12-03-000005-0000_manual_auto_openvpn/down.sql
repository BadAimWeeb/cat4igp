CREATE TEMP TABLE manual_auto_openvpn_downgrade (compatible INTEGER CHECK (compatible = 1));
INSERT INTO manual_auto_openvpn_downgrade SELECT NOT EXISTS (SELECT 1 FROM automatic_openvpn_links WHERE manual_auto=1)
    AND NOT EXISTS (SELECT 1 FROM openvpn_tunnels WHERE listener_port IS NULL);
DROP TABLE manual_auto_openvpn_downgrade;

DROP TRIGGER automatic_openvpn_link_deleted;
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
INSERT INTO mesh_openvpn_links(peer_a,peer_b,tunnel_id,active,ipv6,stun_tcp)
SELECT peer_a,peer_b,tunnel_id,active,ipv6,stun_tcp FROM automatic_openvpn_links;
CREATE INDEX mesh_openvpn_links_peer_b ON mesh_openvpn_links(peer_b);
DROP TABLE automatic_openvpn_links;
ALTER TABLE openvpn_failed_endpoints RENAME TO mesh_openvpn_failed_endpoints;

DROP TRIGGER tunnel_registry_openvpn_insert;
DROP TRIGGER tunnel_registry_openvpn_delete;
DROP TRIGGER tunnel_registry_openvpn_update;
DROP INDEX openvpn_dialer;
ALTER TABLE openvpn_tunnels RENAME TO openvpn_tunnels_previous;
CREATE TABLE openvpn_tunnels (
  id INTEGER PRIMARY KEY,
  listener_node_id INTEGER NOT NULL,
  dialer_node_id INTEGER NOT NULL,
  listener_port INTEGER NOT NULL CHECK (listener_port BETWEEN 1 AND 65535),
  configuration TEXT NOT NULL CHECK (json_valid(configuration)),
  CHECK (listener_node_id <> dialer_node_id),
  UNIQUE (listener_node_id, listener_port)
);
INSERT INTO openvpn_tunnels SELECT * FROM openvpn_tunnels_previous;
DROP TABLE openvpn_tunnels_previous;
CREATE INDEX openvpn_dialer ON openvpn_tunnels(dialer_node_id);
CREATE TRIGGER tunnel_registry_openvpn_insert AFTER INSERT ON openvpn_tunnels BEGIN
  SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM application_kv WHERE key='management_id/tunnel' AND CAST(value AS INTEGER)=NEW.id-1) THEN RAISE(ABORT,'invalid management ID') END;
  INSERT INTO tunnel_id_registry VALUES(NEW.id,'openvpn');
  UPDATE application_kv SET value=json(NEW.id) WHERE key='management_id/tunnel';
END;
CREATE TRIGGER tunnel_registry_openvpn_delete AFTER DELETE ON openvpn_tunnels BEGIN
  DELETE FROM tunnel_id_registry WHERE id=OLD.id AND kind='openvpn';
END;
CREATE TRIGGER tunnel_registry_openvpn_update BEFORE UPDATE OF id ON openvpn_tunnels WHEN NEW.id!=OLD.id BEGIN
  SELECT RAISE(ABORT,'tunnel ID is immutable');
END;
CREATE TRIGGER mesh_openvpn_link_deleted AFTER DELETE ON openvpn_tunnels BEGIN
    DELETE FROM mesh_openvpn_links WHERE tunnel_id = OLD.id;
    DELETE FROM mesh_openvpn_failed_endpoints WHERE tunnel_id = OLD.id;
END;
