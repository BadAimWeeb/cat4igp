use diesel::{prelude::*, sql_types::{BigInt, Integer, Text}};
use rand08::{Rng, RngCore, rngs::OsRng};
use std::collections::{BTreeSet, HashMap, HashSet};

type MeshPolicy = [Option<Option<i32>>; 2]; // Disabled, automatic MTU, or explicit MTU.

pub(crate) fn set_policy(conn: &mut SqliteConnection, mesh: i32, policy: MeshPolicy) -> QueryResult<()> {
    for (index, mtu) in policy.into_iter().enumerate() {
        let version = index as i32 + 2;
        if let Some(mtu) = mtu {
            diesel::sql_query("INSERT INTO mesh_l2tp_policy(mesh_id,version,mtu) VALUES (?,?,?) ON CONFLICT(mesh_id,version) DO UPDATE SET mtu=excluded.mtu")
                .bind::<Integer, _>(mesh).bind::<Integer, _>(version)
                .bind::<diesel::sql_types::Nullable<Integer>, _>(mtu).execute(conn)?;
        } else {
            diesel::sql_query("DELETE FROM mesh_l2tp_policy WHERE mesh_id=? AND version=?")
                .bind::<Integer, _>(mesh).bind::<Integer, _>(version).execute(conn)?;
        }
    }
    Ok(())
}

#[derive(QueryableByName)]
struct Policy {
    #[diesel(sql_type = Integer)] mesh_id: i32,
    #[diesel(sql_type = Integer)] version: i32,
    #[diesel(sql_type = diesel::sql_types::Nullable<Integer>)] mtu: Option<i32>,
}

pub(crate) fn policy(conn: &mut SqliteConnection, mesh: i32) -> QueryResult<MeshPolicy> {
    let mut policy = [None; 2];
    for row in diesel::sql_query("SELECT mesh_id,version,mtu FROM mesh_l2tp_policy WHERE mesh_id=?")
        .bind::<Integer, _>(mesh).load::<Policy>(conn)? {
        policy[(row.version - 2) as usize] = Some(row.mtu);
    }
    Ok(policy)
}

pub(crate) fn policies(conn: &mut SqliteConnection) -> QueryResult<HashMap<i32, [Option<Option<i32>>; 2]>> {
    let mut result = HashMap::<i32, [Option<Option<i32>>; 2]>::new();
    for row in diesel::sql_query("SELECT mesh_id,version,mtu FROM mesh_l2tp_policy").load::<Policy>(conn)? {
        result.entry(row.mesh_id).or_default()[(row.version - 2) as usize] = Some(row.mtu);
    }
    Ok(result)
}

#[derive(QueryableByName)]
struct Present { #[diesel(sql_type = Integer)] value: i32 }

pub(crate) fn is_managed(conn: &mut SqliteConnection, id: i32) -> QueryResult<bool> {
    Ok(diesel::sql_query("SELECT EXISTS(SELECT 1 FROM mesh_l2tp_links WHERE tunnel_id=?) AS value")
        .bind::<Integer, _>(id).get_result::<Present>(conn)?.value != 0)
}

pub(crate) fn matches_managed_pair(conn: &mut SqliteConnection, id: i32, first: i32, endpoints: [std::net::IpAddr; 2]) -> QueryResult<bool> {
    use crate::schema::wireguard_tunnels as w;
    let Some(mut pair) = crate::wireguard_ipv4::load(conn, id)? else { return Ok(false) };
    if w::table.find(id).select(w::node_id_peer1).first::<i32>(conn)? != first { pair.reverse(); }
    Ok(pair.map(std::net::IpAddr::V4) == endpoints)
}

#[derive(QueryableByName)]
struct Link {
    #[diesel(sql_type = Integer)] parent_id: i32,
    #[diesel(sql_type = Integer)] version: i32,
    #[diesel(sql_type = Integer)] node_id_peer1: i32,
    #[diesel(sql_type = Integer)] node_id_peer2: i32,
    #[diesel(sql_type = Integer)] mtu: i32,
    #[diesel(sql_type = diesel::sql_types::Nullable<Integer>)] tunnel_id: Option<i32>,
}

fn delete(conn: &mut SqliteConnection, id: i32, version: i32) -> QueryResult<()> {
    if version == 3 {
        diesel::sql_query("DELETE FROM application_kv WHERE key=?")
            .bind::<Text, _>(format!("l2tp_active/{id}")).execute(conn)?;
    }
    let sql = if version == 2 { "DELETE FROM l2tpv2_tunnels WHERE id=?" } else { "DELETE FROM l2tpv3_tunnels WHERE id=?" };
    diesel::sql_query(sql).bind::<Integer, _>(id).execute(conn)?;
    Ok(())
}

/// Derived ownership: any enabled mesh owning the WireGuard parent requests the child.
/// A child is never adopted from, or confused with, a manually managed tunnel.
/// The caller holds a write transaction and publishes revisions for affected peers.
pub(crate) fn reconcile(conn: &mut SqliteConnection, node: Option<i32>) -> QueryResult<BTreeSet<i32>> {
    use diesel::sql_types::Nullable;
    let mut affected = BTreeSet::new();
    let obsolete = diesel::sql_query("SELECT w.id AS parent_id,l.version,w.node_id_peer1,w.node_id_peer2,w.mtu,l.tunnel_id \
        FROM mesh_l2tp_links l JOIN wireguard_tunnels w ON w.id=l.parent_id \
        WHERE (?1 IS NULL OR w.node_id_peer1=?1 OR w.node_id_peer2=?1) AND NOT EXISTS (\
            SELECT 1 FROM tunnel_intents i JOIN mesh_l2tp_policy p ON p.mesh_id=i.mesh_id \
            JOIN mesh_groups m ON m.id=p.mesh_id \
            JOIN mesh_group_memberships a ON a.mesh_group_id=p.mesh_id AND a.node_id=w.node_id_peer1 \
            JOIN mesh_group_memberships b ON b.mesh_group_id=p.mesh_id AND b.node_id=w.node_id_peer2 \
            WHERE i.kind='mesh' AND i.tunnel_id=l.parent_id AND p.version=l.version \
              AND (m.topology='full' OR a.mesh_group<>b.mesh_group))")
        .bind::<Nullable<Integer>, _>(node).load::<Link>(conn)?;
    for row in obsolete {
        if let Some(id) = row.tunnel_id { delete(conn, id, row.version)?; }
        affected.extend([row.node_id_peer1, row.node_id_peer2]);
    }
    let desired = diesel::sql_query("SELECT w.id AS parent_id,p.version,w.node_id_peer1,w.node_id_peer2,\
        MIN(COALESCE(p.mtu, CASE p.version WHEN 2 THEN max(w.mtu-40,1280) ELSE w.mtu-64 END)) AS mtu,l.tunnel_id \
        FROM mesh_l2tp_policy p JOIN tunnel_intents i ON i.kind='mesh' AND i.mesh_id=p.mesh_id \
        JOIN mesh_groups m ON m.id=p.mesh_id \
        JOIN wireguard_tunnels w ON w.id=i.tunnel_id \
        JOIN mesh_group_memberships a ON a.mesh_group_id=p.mesh_id AND a.node_id=w.node_id_peer1 \
        JOIN mesh_group_memberships b ON b.mesh_group_id=p.mesh_id AND b.node_id=w.node_id_peer2 \
        LEFT JOIN mesh_l2tp_links l ON l.parent_id=w.id AND l.version=p.version \
        WHERE (m.topology='full' OR a.mesh_group<>b.mesh_group) \
          AND (?1 IS NULL OR w.node_id_peer1=?1 OR w.node_id_peer2=?1) GROUP BY w.id,p.version ORDER BY w.id,p.version")
        .bind::<Nullable<Integer>, _>(node).load::<Link>(conn)?;
    let mut features = HashMap::new();
    let mut resources = None;
    for row in desired {
        let [a,b] = [row.node_id_peer1,row.node_id_peer2];
        for peer in [a,b] {
            if let std::collections::hash_map::Entry::Vacant(entry) = features.entry(peer) {
                entry.insert(crate::db::feature_support(conn, peer)?.unwrap_or_default());
            }
        }
        let supported = [features[&a],features[&b]].iter().all(|f| f.wireguard && if row.version == 2 { f.l2tp_v2 } else { f.l2tp_v3 });
        let mtu = row.mtu;
        match (row.tunnel_id, supported) {
            (None, true) => {
                if resources.is_none() { resources = Some(Resources::load(conn)?); }
                create(conn, &row, mtu, resources.as_mut().unwrap())?;
            }
            (Some(id), false) => delete(conn, id, row.version)?,
            (Some(id), true) => {
                let sql = if row.version == 2 { "UPDATE l2tpv2_tunnels SET mtu=?1 WHERE id=?2 AND mtu<>?1" }
                    else { "UPDATE l2tpv3_tunnels SET mtu=?1 WHERE id=?2 AND mtu<>?1" };
                if diesel::sql_query(sql).bind::<Integer, _>(mtu).bind::<Integer, _>(id).execute(conn)? == 0 { continue; }
            }
            (None, false) => continue,
        }
        affected.extend([a,b]);
    }
    Ok(affected)
}

struct Resources {
    sessions: HashSet<u32>,
    ports: HashSet<(i32, i32)>,
    addresses: crate::wireguard_ipv4::LinkPool,
}

impl Resources {
    fn load(conn: &mut SqliteConnection) -> QueryResult<Self> {
        let mut used = Self { sessions: HashSet::new(), ports: HashSet::new(), addresses: crate::wireguard_ipv4::LinkPool::load(conn)? };
        for row in crate::db::l2tp_v2_rows(conn)? {
            used.ports.extend([(row.node_id_peer1,row.udp_port_peer1),(row.node_id_peer2,row.udp_port_peer2)]);
        }
        for row in crate::db::all_l2tp_rows(conn)? {
            used.ports.extend([(row.node_id_peer1,row.udp_port_peer1),(row.node_id_peer2,row.udp_port_peer2)]);
            used.sessions.extend([row.session_id_peer1 as u32, row.session_id_peer2 as u32]);
        }
        Ok(used)
    }

    fn port(&mut self, node: i32) -> QueryResult<i32> {
        const BASE: i32 = 49152;
        const COUNT: i32 = 65536 - BASE;
        let start = OsRng.gen_range(0..COUNT);
        (0..COUNT).map(|n| BASE + (start+n)%COUNT).find(|&port| self.ports.insert((node,port)))
            .ok_or(diesel::result::Error::RollbackTransaction)
    }

    fn ppp_pair(&mut self) -> QueryResult<[String; 2]> {
        self.addresses.take(0).map(|pair| pair.map(|addr| addr.to_string())).ok_or(diesel::result::Error::RollbackTransaction)
    }
}

fn random_hex<const N: usize>() -> String {
    let mut bytes = [0; N];
    OsRng.fill_bytes(&mut bytes);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(N * 2);
    for byte in bytes {
        result.push(char::from(HEX[usize::from(byte >> 4)]));
        result.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    result
}

fn create(conn: &mut SqliteConnection, row: &Link, mtu: i32, resources: &mut Resources) -> QueryResult<()> {
    let id = crate::db::next_management_id(conn, "tunnel")?;
    let [a,b] = [row.node_id_peer1,row.node_id_peer2];
    let [local,remote] = crate::wireguard_ipv4::ensure_from_pool(conn, row.parent_id, &mut resources.addresses)?.map(|addr| addr.to_string());
    let [port_a,port_b] = [resources.port(a)?,resources.port(b)?];
    if row.version == 2 {
        let [ppp_a,ppp_b] = resources.ppp_pair()?;
        diesel::sql_query("INSERT INTO l2tpv2_tunnels VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")
            .bind::<Integer,_>(id).bind::<Integer,_>(a).bind::<Integer,_>(b)
            .bind::<Text,_>(local).bind::<Text,_>(remote).bind::<Integer,_>(port_a).bind::<Integer,_>(port_b)
            .bind::<Text,_>(ppp_a).bind::<Text,_>(ppp_b).bind::<Text,_>(random_hex::<32>())
            .bind::<Integer,_>(mtu).bind::<Integer,_>(row.parent_id).execute(conn)?;
    } else {
        let session_a = loop { let candidate = OsRng.gen_range(1..=u32::MAX); if resources.sessions.insert(candidate) { break candidate; } };
        let session_b = loop { let candidate = OsRng.gen_range(1..=u32::MAX); if resources.sessions.insert(candidate) { break candidate; } };
        diesel::sql_query("INSERT INTO l2tpv3_tunnels VALUES (?,'static',?,?,?,?,?,?,?,?,?,?,'wireguard',?,?)")
            .bind::<Integer,_>(id).bind::<Integer,_>(a).bind::<Integer,_>(b)
            .bind::<Text,_>(local).bind::<Text,_>(remote).bind::<Integer,_>(port_a).bind::<Integer,_>(port_b)
            .bind::<BigInt,_>(i64::from(session_a)).bind::<BigInt,_>(i64::from(session_b))
            .bind::<Text,_>(random_hex::<8>()).bind::<Text,_>(random_hex::<8>())
            .bind::<Integer,_>(row.parent_id).bind::<Integer,_>(mtu).execute(conn)?;
        diesel::sql_query("INSERT INTO application_kv VALUES (?,'true')")
            .bind::<Text,_>(format!("l2tp_active/{id}")).execute(conn)?;
    }
    diesel::sql_query("INSERT INTO mesh_l2tp_links VALUES (?,?,?)")
        .bind::<Integer,_>(row.parent_id).bind::<Integer,_>(row.version).bind::<Integer,_>(id).execute(conn)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::{Action, Mutation, Operation};
    use cat4igp_shared::control::FeatureSupport;
    use diesel::connection::SimpleConnection;

    #[test]
    fn both_versions_follow_each_underlay_and_shared_mesh_ownership() {
        let mut conn = SqliteConnection::establish(":memory:").unwrap();
        crate::db::migrate(&mut conn, true).unwrap();
        conn.batch_execute("INSERT INTO nodes(id,name,auth_key) VALUES(1,'a','a'),(2,'b','b');
            INSERT INTO application_kv SELECT 'wireguard_key/' || id, json_object('public_key',auth_key,'created_at','2026-01-01') FROM nodes;
            INSERT INTO node_control_identities(node_id,peer_id,signing_key,encryption_key) VALUES(1,'a','a','a'),(2,'b','b','b');").unwrap();
        let at = chrono::Utc::now().naive_utc();
        let command = |conn: &mut SqliteConnection, request_id: &str, action| {
            crate::admin::apply(conn, &Mutation { request_id: request_id.into(), action, applied_at: at }).unwrap()
        };
        let create = |enabled| Action::CreateMesh {
            name: "test".into(), auto_wireguard: enabled, mtu: if enabled { 1420 } else { 0 },
            fec: false, faketcp: false, wireguard_family: None, auto_l2tp_v2: true, auto_l2tp_v3: true,
            auto_l2tp_v2_mtu: Some(1320), auto_l2tp_v3_mtu: Some(1100),
            dedicated_wireguard: false,
            topology: Default::default(),
            auto_openvpn: false,
            openvpn_family: None,
            openvpn_mtu: None,
        };
        assert!(command(&mut conn, "invalid", create(false)).is_err());
        for mesh in [1, 2] {
            assert!(command(&mut conn, &format!("mesh{mesh}"), create(true)).is_ok());
            for node in [1, 2] {
                let key = format!("join{mesh}-{node}");
                let add = Action::AddMembership { mesh_id: mesh, node_id: node, group: None };
                assert_eq!(command(&mut conn, &key, add.clone()), command(&mut conn, &key, add));
            }
        }
        let inventory = crate::admin::read(&mut conn, Operation::Inventory).unwrap();
        assert_eq!(inventory["meshes"][0]["auto_l2tp_v2"], true);
        assert_eq!(inventory["meshes"][0]["auto_l2tp_v3"], true);
        assert!(crate::db::l2tp_v2_rows(&mut conn).unwrap().is_empty());
        assert!(crate::db::l2tp_rows(&mut conn).unwrap().is_empty());
        let features = FeatureSupport { wireguard: true, l2tp_v2: true, l2tp_v3: true, ..Default::default() };
        crate::db::set_feature_support(&mut conn, 1, features).unwrap();
        assert!(reconcile(&mut conn, Some(1)).unwrap().is_empty());
        crate::db::set_feature_support(&mut conn, 2, features).unwrap();
        assert_eq!(reconcile(&mut conn, Some(2)).unwrap(), BTreeSet::from([1, 2]));
        assert!(reconcile(&mut conn, Some(2)).unwrap().is_empty());
        let v2 = crate::db::l2tp_v2_rows(&mut conn).unwrap();
        let v3 = crate::db::l2tp_rows(&mut conn).unwrap();
        assert_eq!((v2.len(), v3.len()), (2, 2));
        assert_ne!(v2[0].wireguard_tunnel_id, v2[1].wireguard_tunnel_id);
        let mut ports = HashSet::new();
        let mut ppp = HashSet::new();
        for (v2, v3) in v2.iter().zip(&v3) {
            assert_eq!(v2.wireguard_tunnel_id, v3.wireguard_tunnel_id);
            assert_eq!((v2.mtu, v3.mtu), (1320, 1100));
            let [a,b] = crate::wireguard_ipv4::load(&mut conn, v2.wireguard_tunnel_id.unwrap()).unwrap().unwrap().map(|addr| addr.to_string());
            assert_eq!((&v2.endpoint_peer1, &v2.endpoint_peer2), (&a, &b));
            assert_eq!((&v3.endpoint_peer1, &v3.endpoint_peer2), (&a, &b));
            assert_eq!(v3.security_mode, "wireguard");
            assert_eq!(v2.secret.len(), 64);
            assert_eq!((v3.cookie_peer1.len(), v3.cookie_peer2.len()), (16, 16));
            for address in [&v2.address_peer1, &v2.address_peer2] {
                assert!(address.parse::<std::net::Ipv4Addr>().unwrap().is_link_local());
                assert!(address != &a && address != &b && ppp.insert(address));
            }
            for pair in [(1,v2.udp_port_peer1),(2,v2.udp_port_peer2),(1,v3.udp_port_peer1),(2,v3.udp_port_peer2)] {
                assert!(ports.insert(pair));
            }
        }
        assert!(command(&mut conn, "delete-owned", Action::DeleteL2tpTunnel { id: v3[0].id }).is_err());
        crate::db::create_wireguard_tunnel(&mut conn, 2, 1, 1420, false).unwrap();
        let toggle = |mesh, dedicated| Action::SetMeshWireguardSharing { id: mesh, dedicated_wireguard: dedicated };
        let inventory = |conn: &mut SqliteConnection| crate::admin::read(conn, Operation::Inventory).unwrap();
        let shared = inventory(&mut conn);
        let dedicated = command(&mut conn, "dedicate", toggle(1, true));
        let receipt: serde_json::Value = serde_json::from_str(dedicated.as_ref().unwrap().as_deref().unwrap()).unwrap();
        assert_eq!(receipt["affected_nodes"], serde_json::json!([1, 2]));
        assert_eq!(command(&mut conn, "dedicate", toggle(1, true)), dedicated);
        assert!(command(&mut conn, "already-dedicated", toggle(1, true)).is_ok());
        assert!(command(&mut conn, "already-member", Action::AddMembership { mesh_id: 1, node_id: 2, group: None }).is_ok());
        let split = inventory(&mut conn);
        assert_eq!(split["meshes"][0]["dedicated_wireguard"], true);
        let links = split["tunnels"].as_array().unwrap();
        assert_eq!(links.len(), 4);
        for link in links {
            let intents = link["intents"].as_array().unwrap();
            if intents.iter().any(|i| i["mesh_id"] == 1) {
                assert_eq!(intents.len(), 1);
                assert!(!shared["tunnels"].as_array().unwrap().iter().any(|old| old["id"] == link["id"]));
            } else {
                let old = shared["tunnels"].as_array().unwrap().iter().find(|old| old["id"] == link["id"]).unwrap();
                assert!(intents.iter().any(|i| i["mesh_id"] == 2));
                assert_eq!(intents.iter().any(|i| i["kind"] == "manual"), old["intents"].as_array().unwrap().iter().any(|i| i["kind"] == "manual"));
            }
        }
        let split_v2 = crate::db::l2tp_v2_rows(&mut conn).unwrap();
        let split_v3 = crate::db::l2tp_rows(&mut conn).unwrap();
        for link in links {
            let parent = Some(link["id"].as_i64().unwrap() as i32);
            assert_eq!(split_v2.iter().filter(|child| child.wireguard_tunnel_id == parent).count(), 1);
            assert_eq!(split_v3.iter().filter(|child| child.wireguard_tunnel_id == parent).count(), 1);
        }
        assert!(command(&mut conn, "share", toggle(1, false)).is_ok());
        assert_eq!(inventory(&mut conn), shared);

        assert!(command(&mut conn, "leave", Action::RemoveMembership { mesh_id: 1, node_id: 2 }).is_ok());
        assert_eq!(crate::db::l2tp_v2_rows(&mut conn).unwrap()[0].id, v2[0].id);
        assert_eq!(crate::db::l2tp_rows(&mut conn).unwrap()[0].id, v3[0].id);

        // With no other IPv6 underlay to adopt, enabling sharing keeps the link and children.
        assert!(command(&mut conn, "dedicate-2", toggle(2, true)).is_ok());
        let v6 = |data: serde_json::Value| data["tunnels"].as_array().unwrap().iter()
            .find(|t| t["ipv6"] == true).unwrap()["id"].as_i64().unwrap() as i32;
        let parent = v6(inventory(&mut conn));
        let v6_children = |conn: &mut SqliteConnection| (
            crate::db::l2tp_v2_rows(conn).unwrap().into_iter().find(|t| t.wireguard_tunnel_id == Some(parent)).unwrap().id,
            crate::db::l2tp_rows(conn).unwrap().into_iter().find(|t| t.wireguard_tunnel_id == Some(parent)).unwrap().id,
        );
        let children = v6_children(&mut conn);
        assert!(command(&mut conn, "share-2", toggle(2, false)).is_ok());
        assert_eq!(v6(inventory(&mut conn)), parent);
        assert_eq!(v6_children(&mut conn), children);
        assert!(command(&mut conn, "delete-mesh", Action::DeleteMesh { id: 2 }).is_ok());
        assert!(crate::db::l2tp_v2_rows(&mut conn).unwrap().is_empty());
        assert!(crate::db::l2tp_rows(&mut conn).unwrap().is_empty());
    }
}
