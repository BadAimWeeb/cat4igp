DROP TRIGGER mesh_openvpn_link_deleted;
DROP TRIGGER tunnel_registry_openvpn_insert;
DROP TRIGGER tunnel_registry_openvpn_delete;
DROP TRIGGER tunnel_registry_openvpn_update;
DROP INDEX openvpn_dialer;
ALTER TABLE openvpn_tunnels RENAME TO openvpn_tunnels_previous;
CREATE TABLE openvpn_tunnels (
  id INTEGER PRIMARY KEY,
  listener_node_id INTEGER NOT NULL,
  dialer_node_id INTEGER NOT NULL,
  listener_port INTEGER CHECK (listener_port BETWEEN 1 AND 65535),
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

CREATE TABLE automatic_openvpn_links (
    tunnel_id INTEGER PRIMARY KEY,
    peer_a INTEGER NOT NULL,
    peer_b INTEGER NOT NULL,
    ipv6 INTEGER NOT NULL CHECK (ipv6 IN (0, 1)),
    active INTEGER NOT NULL CHECK (active IN (0, 1)),
    stun_tcp INTEGER NOT NULL DEFAULT 0 CHECK (stun_tcp IN (0, 1)),
    mesh_managed INTEGER NOT NULL CHECK (mesh_managed IN (0, 1)),
    manual_auto INTEGER NOT NULL CHECK (manual_auto IN (0, 1)),
    dedicated INTEGER NOT NULL CHECK (dedicated IN (0, 1)),
    CHECK (peer_a < peer_b),
    CHECK (mesh_managed=1 OR manual_auto=1),
    CHECK (dedicated=0 OR (manual_auto=1 AND mesh_managed=0))
);
INSERT INTO automatic_openvpn_links
SELECT tunnel_id,peer_a,peer_b,ipv6,active,stun_tcp,1,0,0 FROM mesh_openvpn_links;
DROP TABLE mesh_openvpn_links;
CREATE INDEX automatic_openvpn_pair ON automatic_openvpn_links(peer_a,peer_b,ipv6);
CREATE INDEX automatic_openvpn_peer_b ON automatic_openvpn_links(peer_b);
CREATE UNIQUE INDEX automatic_openvpn_mesh_pair ON automatic_openvpn_links(peer_a,peer_b,ipv6) WHERE mesh_managed=1;
ALTER TABLE mesh_openvpn_failed_endpoints RENAME TO openvpn_failed_endpoints;
CREATE TRIGGER automatic_openvpn_link_deleted AFTER DELETE ON openvpn_tunnels BEGIN
    DELETE FROM automatic_openvpn_links WHERE tunnel_id = OLD.id;
    DELETE FROM openvpn_failed_endpoints WHERE tunnel_id = OLD.id;
END;
