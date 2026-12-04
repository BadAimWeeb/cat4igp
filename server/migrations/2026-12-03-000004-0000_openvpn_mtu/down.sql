CREATE TEMP TABLE openvpn_mtu_downgrade (compatible INTEGER CHECK (compatible = 1));
INSERT INTO openvpn_mtu_downgrade SELECT NOT EXISTS (SELECT 1 FROM mesh_openvpn_policy WHERE mtu<>1500)
    AND NOT EXISTS (SELECT 1 FROM openvpn_tunnels WHERE json_extract(configuration,'$.mtu')>1500);
DROP TABLE openvpn_mtu_downgrade;
ALTER TABLE mesh_openvpn_policy DROP COLUMN mtu;
