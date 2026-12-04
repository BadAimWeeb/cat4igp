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
}

pub(crate) fn ensure(conn: &mut SqliteConnection, id: i32) -> QueryResult<[Ipv4Addr; 2]> {
    if let Some(pair) = load(conn, id)? { return Ok(pair); }
    let mut pool = LinkPool::load(conn)?;
    allocate(conn, id, &mut pool)
}

pub(crate) fn ensure_from_pool(conn: &mut SqliteConnection, id: i32, pool: &mut LinkPool) -> QueryResult<[Ipv4Addr; 2]> {
    if let Some(pair) = load(conn, id)? { return Ok(pair); }
    allocate(conn, id, pool)
}

fn allocate(conn: &mut SqliteConnection, id: i32, pool: &mut LinkPool) -> QueryResult<[Ipv4Addr; 2]> {
    let start = (id as u32).wrapping_mul(0x9e37_79b9) % PAIRS;
    let pair = pool.take(start).ok_or(Error::RollbackTransaction)?;
    use crate::schema::application_kv::dsl::*;
    diesel::insert_into(application_kv).values((key.eq(format!("{PREFIX}{id}")), value.eq(serde_json::to_string(&pair).map_err(|_| invalid())?))).execute(conn)?;
    Ok(pair)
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
