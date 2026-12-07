use diesel::{prelude::*, result::{Error, QueryResult}, sql_types::Text};
use std::net::Ipv4Addr;

const PREFIX: &str = "wireguard_ipv4/";
const FIRST: u32 = 256;
const PAIRS: u32 = 254 * 128;

fn invalid() -> Error {
    Error::DeserializationError(Box::new(std::io::Error::other("invalid persisted WireGuard IPv4 pair")))
}

pub(crate) fn load(conn: &mut SqliteConnection, id: i32) -> QueryResult<Option<[Ipv4Addr; 2]>> {
    use crate::schema::application_kv::dsl::*;
    application_kv.find(format!("{PREFIX}{id}")).select(value).first::<String>(conn).optional()?
        .map(|raw| serde_json::from_str(&raw).map_err(|_| invalid())).transpose()
}

pub(crate) struct LinkPool(std::collections::HashSet<Ipv4Addr>);

impl LinkPool {
    pub(crate) fn load(conn: &mut SqliteConnection) -> QueryResult<Self> {
        #[derive(QueryableByName)]
        struct Address { #[diesel(sql_type = Text)] address: String }
        Ok(Self(diesel::sql_query("SELECT json_extract(value,'$[0]') AS address FROM application_kv WHERE key GLOB 'wireguard_ipv4/*'
            UNION SELECT json_extract(value,'$[1]') FROM application_kv WHERE key GLOB 'wireguard_ipv4/*'
            UNION SELECT json_extract(configuration,'$.listener_address') FROM openvpn_tunnels
            UNION SELECT json_extract(configuration,'$.dialer_address') FROM openvpn_tunnels
            UNION SELECT endpoint_peer1 FROM l2tpv2_tunnels UNION SELECT endpoint_peer2 FROM l2tpv2_tunnels
            UNION SELECT address_peer1 FROM l2tpv2_tunnels UNION SELECT address_peer2 FROM l2tpv2_tunnels
            UNION SELECT endpoint_peer1 FROM l2tpv3_tunnels UNION SELECT endpoint_peer2 FROM l2tpv3_tunnels")
            .load::<Address>(conn)?.into_iter().filter_map(|row| row.address.parse().ok()).collect()))
    }

    pub(crate) fn is_free(&self, pair: [Ipv4Addr; 2]) -> bool {
        pair.iter().all(|ip| !self.0.contains(ip))
    }

    pub(crate) fn take(&mut self, start: u32) -> Option<[Ipv4Addr; 2]> {
        for offset in 0..PAIRS {
            let first = u32::from(Ipv4Addr::new(169, 254, 0, 0)) + FIRST + 2 * ((start + offset) % PAIRS);
            let pair = [Ipv4Addr::from(first), Ipv4Addr::from(first + 1)];
            if self.is_free(pair) {
                self.0.extend(pair);
                return Some(pair);
            }
        }
        None
    }

    /// Persist a pair for a WireGuard tunnel whose allocation key is known to be absent.
    pub(crate) fn allocate_wireguard(&mut self, conn: &mut SqliteConnection, id: i32) -> QueryResult<[Ipv4Addr; 2]> {
        let start = (id as u32).wrapping_mul(0x9e37_79b9) % PAIRS;
        let pair = self.take(start).ok_or(Error::RollbackTransaction)?;
        use crate::schema::application_kv::dsl::*;
        diesel::insert_into(application_kv).values((key.eq(format!("{PREFIX}{id}")), value.eq(serde_json::to_string(&pair).map_err(|_| invalid())?))).execute(conn)?;
        Ok(pair)
    }
}

pub(crate) fn ensure(conn: &mut SqliteConnection, id: i32) -> QueryResult<[Ipv4Addr; 2]> {
    if let Some(pair) = load(conn, id)? { return Ok(pair); }
    LinkPool::load(conn)?.allocate_wireguard(conn, id)
}

pub(crate) fn ensure_from_pool(conn: &mut SqliteConnection, id: i32, pool: &mut LinkPool) -> QueryResult<[Ipv4Addr; 2]> {
    if let Some(pair) = load(conn, id)? { return Ok(pair); }
    pool.allocate_wireguard(conn, id)
}

#[test]
fn shared_link_pool_excludes_both_protocols_existing_pairs() {
    use diesel::connection::SimpleConnection;
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    crate::db::migrate(&mut conn, true).unwrap();
    let start = 2_u32.wrapping_mul(0x9e37_79b9) % PAIRS;
    let reserved = LinkPool::load(&mut conn).unwrap().take(start).unwrap();
    let config = serde_json::json!({"listener_address": reserved[0], "dialer_address": reserved[1]});
    conn.batch_execute("INSERT INTO nodes(id,name,auth_key) VALUES(1,'a','a'),(2,'b','b');").unwrap();
    diesel::sql_query("INSERT INTO openvpn_tunnels VALUES (1,1,2,51820,?)")
        .bind::<Text, _>(config.to_string()).execute(&mut conn).unwrap();
    let wg = ensure(&mut conn, 2).unwrap();
    assert_ne!(wg, reserved);
    let mut pool = LinkPool::load(&mut conn).unwrap();
    assert!(!pool.is_free(wg));
    assert!(!pool.is_free(reserved));
    let next = pool.take(start).unwrap();
    assert!(![wg, reserved].contains(&next));
}

/// Assign addresses to existing tunnels before starting the control plane.
pub(crate) fn backfill(conn: &mut SqliteConnection) -> QueryResult<()> {
    use crate::schema::wireguard_tunnels as wg;
    conn.immediate_transaction(|conn| {
        let mut affected = std::collections::BTreeSet::new();
        for (id, first, second) in wg::table.select((wg::id, wg::node_id_peer1, wg::node_id_peer2)).order(wg::id).load::<(i32, i32, i32)>(conn)? {
            if load(conn, id)?.is_none() {
                ensure(conn, id)?;
                affected.extend([first, second]);
            }
        }
        use crate::schema::node_control_identities as identity;
        for node in affected {
            let revision = identity::table.find(node).select(identity::topology_revision).first::<i64>(conn).optional()?;
            if let Some(revision) = revision {
                let revision = revision.checked_add(1).ok_or(Error::RollbackTransaction)?;
                diesel::update(identity::table.find(node)).set((identity::topology_revision.eq(revision),
                    identity::updated_at.eq(chrono::Utc::now().naive_utc()))).execute(conn)?;
            }
        }
        Ok(())
    })
}

#[test]
fn wireguard_ipv4_allocations_are_stable_and_distinct() {
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    crate::db::migrate(&mut conn, true).unwrap();
    let a = ensure(&mut conn, 1).unwrap();
    let b = ensure(&mut conn, 2).unwrap();
    assert_eq!(ensure(&mut conn, 1).unwrap(), a);
    assert_ne!(a[0], b[0]);
    for [first, second] in [a, b] {
        assert!(first.is_link_local());
        assert!((1..=254).contains(&first.octets()[2]));
        assert_eq!(u32::from(first) ^ 1, u32::from(second));
    }
}

#[test]
fn mesh_mtu_move_allocates_for_reused_and_new_links_in_intent_order() {
    use crate::schema::{mesh_groups, tunnel_intents, wireguard_tunnels};
    use diesel::connection::SimpleConnection;

    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    crate::db::migrate(&mut conn, true).unwrap();
    conn.batch_execute("INSERT INTO nodes(id,name,auth_key) VALUES(1,'a','a'),(2,'b','b'),(3,'c','c'),(4,'d','d');
        INSERT INTO mesh_groups(id,name,auto_wireguard,auto_wireguard_mtu,created_at) VALUES
            (1,'mesh',1,1380,'2026-01-01 00:00:00'),(2,'dedicated',1,1380,'2026-01-01 00:00:00');
        INSERT INTO wireguard_tunnels(id,node_id_peer1,node_id_peer2,endpoint_ipv6,mtu) VALUES
            (1,1,2,0,1420),(2,2,1,0,1380),(3,1,3,0,1420),(4,1,4,0,1420),(5,4,1,0,1380),
            (6,1,3,0,1380),(7,1,2,0,1380);
        INSERT INTO tunnel_intents VALUES(1,'mesh',1),(1,'manual',0),(2,'manual',0),(3,'mesh',1),
            (4,'mesh',1),(5,'manual',0),(6,'mesh',2),(7,'manual',0);
        INSERT INTO application_kv VALUES('mesh_dedicated_wireguard/2','true');
        UPDATE application_kv SET value='12545' WHERE key='management_id/tunnel';").unwrap();
    let original = ensure(&mut conn, 5).unwrap();
    let mesh = mesh_groups::table.find(1).first::<crate::models::MeshGroup>(&mut conn).unwrap();

    // IDs 2 and 12546 hash to the same initial address pair; the earlier intent gets it.
    let start = 2_u32.wrapping_mul(0x9e37_79b9) % PAIRS;
    let mut expected = LinkPool::load(&mut conn).unwrap();
    let first = expected.take(start).unwrap();
    let second = expected.take(start).unwrap();
    let profile = conn.immediate_transaction(|conn| crate::db::move_mesh_wireguard(conn, &mesh, None, mesh.created_at)).unwrap();

    assert_eq!(load(&mut conn, 2).unwrap(), Some(first));
    assert_eq!(load(&mut conn, 12546).unwrap(), Some(second));
    assert_eq!(load(&mut conn, 5).unwrap(), Some(original));
    assert_eq!(wireguard_tunnels::table.find(12546).select((wireguard_tunnels::node_id_peer1,
        wireguard_tunnels::node_id_peer2, wireguard_tunnels::mtu)).first::<(i32, i32, i32)>(&mut conn).unwrap(), (1, 3, 1380));
    assert_eq!(tunnel_intents::table.select((tunnel_intents::tunnel_id, tunnel_intents::kind, tunnel_intents::mesh_id))
        .order((tunnel_intents::tunnel_id, tunnel_intents::kind)).load::<(i32, String, i32)>(&mut conn).unwrap(), [
            (1, "manual".to_owned(), 0), (2, "manual".to_owned(), 0), (2, "mesh".to_owned(), 1),
            (5, "manual".to_owned(), 0), (5, "mesh".to_owned(), 1), (6, "mesh".to_owned(), 2),
            (7, "manual".to_owned(), 0), (12546, "mesh".to_owned(), 1),
        ]);
    assert_eq!(profile.address_pool_loads, 1);
}
