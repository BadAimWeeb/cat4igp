CREATE TABLE openvpn_tunnels (
  id INTEGER PRIMARY KEY,
  listener_node_id INTEGER NOT NULL,
  dialer_node_id INTEGER NOT NULL,
  listener_port INTEGER NOT NULL CHECK (listener_port BETWEEN 1 AND 65535),
  configuration TEXT NOT NULL CHECK (json_valid(configuration)),
  CHECK (listener_node_id <> dialer_node_id),
  UNIQUE (listener_node_id, listener_port)
);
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
