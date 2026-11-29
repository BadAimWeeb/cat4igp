ALTER TABLE mesh_groups ADD COLUMN wireguard_family TEXT NOT NULL DEFAULT 'both'
    CHECK (wireguard_family IN ('ipv4', 'ipv6', 'both'));

-- Deduplicate overlapping meshes and reuse existing IPv6 tunnels in either direction.
CREATE TEMP TABLE mesh_ipv6_pairs AS
SELECT DISTINCT a.node_id AS a, b.node_id AS b, m.id AS mesh_id, m.auto_wireguard_mtu AS mtu
FROM mesh_groups m
JOIN mesh_group_memberships a ON a.mesh_group_id=m.id
JOIN mesh_group_memberships b ON b.mesh_group_id=m.id AND a.node_id<b.node_id
JOIN nodes na ON na.id=a.node_id
JOIN nodes nb ON nb.id=b.node_id
WHERE m.auto_wireguard=1;

CREATE TEMP TABLE mesh_ipv6_new (id INT NOT NULL PRIMARY KEY CHECK(id BETWEEN 1 AND 2147483647), a INTEGER, b INTEGER, mtu INTEGER);
INSERT INTO mesh_ipv6_new
SELECT (SELECT CAST(value AS INTEGER) FROM application_kv WHERE key='management_id/tunnel')
       + row_number() OVER (ORDER BY a,b), a,b,min(mtu)
FROM mesh_ipv6_pairs p
WHERE NOT EXISTS (SELECT 1 FROM wireguard_tunnels t WHERE t.endpoint_ipv6=1 AND
    ((t.node_id_peer1=p.a AND t.node_id_peer2=p.b) OR (t.node_id_peer1=p.b AND t.node_id_peer2=p.a)))
GROUP BY a,b;

INSERT INTO wireguard_tunnels(id,node_id_peer1,node_id_peer2,mtu,endpoint_ipv6,created_at,updated_at)
SELECT id,a,b,mtu,1,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP FROM mesh_ipv6_new;

CREATE TEMP TABLE mesh_ipv6_intents AS
SELECT p.a,p.b,p.mesh_id,t.id AS tunnel_id FROM mesh_ipv6_pairs p
JOIN wireguard_tunnels t ON t.endpoint_ipv6=1 AND
    ((t.node_id_peer1=p.a AND t.node_id_peer2=p.b) OR (t.node_id_peer1=p.b AND t.node_id_peer2=p.a))
WHERE NOT EXISTS (SELECT 1 FROM tunnel_intents i WHERE i.tunnel_id=t.id AND i.kind='mesh' AND i.mesh_id=p.mesh_id);

CREATE TEMP TABLE mesh_ipv6_revision_guard (ok INTEGER CHECK(ok=1));
INSERT INTO mesh_ipv6_revision_guard SELECT 0 FROM node_control_identities
WHERE topology_revision=9223372036854775807 AND node_id IN (SELECT a FROM mesh_ipv6_intents UNION SELECT b FROM mesh_ipv6_intents);
UPDATE node_control_identities SET topology_revision=topology_revision+1,updated_at=CURRENT_TIMESTAMP
WHERE node_id IN (SELECT a FROM mesh_ipv6_intents UNION SELECT b FROM mesh_ipv6_intents);
INSERT INTO tunnel_intents(tunnel_id,kind,mesh_id) SELECT tunnel_id,'mesh',mesh_id FROM mesh_ipv6_intents;

DROP TABLE mesh_ipv6_revision_guard;
DROP TABLE mesh_ipv6_intents;
DROP TABLE mesh_ipv6_new;
DROP TABLE mesh_ipv6_pairs;
