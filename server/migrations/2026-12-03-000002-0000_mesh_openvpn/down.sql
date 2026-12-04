-- Disable Auto OpenVPN before downgrading; the older controller cannot keep mesh ownership.
CREATE TEMP TABLE mesh_openvpn_downgrade (empty INTEGER CHECK (empty = 1));
INSERT INTO mesh_openvpn_downgrade SELECT NOT EXISTS (SELECT 1 FROM mesh_openvpn_policy) AND NOT EXISTS (SELECT 1 FROM mesh_openvpn_links);
DROP TABLE mesh_openvpn_downgrade;
DROP TRIGGER mesh_openvpn_link_deleted;
DROP TABLE mesh_openvpn_links;
DROP TABLE mesh_openvpn_policy;
