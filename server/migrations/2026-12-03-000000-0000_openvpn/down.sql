CREATE TEMP TABLE openvpn_downgrade_guard (empty INTEGER CHECK (empty=1));
INSERT INTO openvpn_downgrade_guard SELECT NOT EXISTS (SELECT 1 FROM openvpn_tunnels);
DROP TABLE openvpn_downgrade_guard;
DROP TABLE openvpn_tunnels;
