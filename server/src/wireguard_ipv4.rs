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

pub(crate) fn ensure(conn: &mut SqliteConnection, id: i32) -> QueryResult<[Ipv4Addr; 2]> {
    if let Some(pair) = load(conn, id)? { return Ok(pair); }
    #[derive(QueryableByName)]
    struct Start { #[diesel(sql_type = Text)] address: String }
    let used = diesel::sql_query("SELECT json_extract(value,'$[0]') AS address FROM application_kv WHERE key GLOB 'wireguard_ipv4/*'
        UNION SELECT endpoint_peer1 FROM l2tpv2_tunnels UNION SELECT endpoint_peer2 FROM l2tpv2_tunnels
        UNION SELECT endpoint_peer1 FROM l2tpv3_tunnels UNION SELECT endpoint_peer2 FROM l2tpv3_tunnels")
        .load::<Start>(conn)?.into_iter().filter_map(|row| row.address.parse::<Ipv4Addr>().ok())
        .collect::<std::collections::HashSet<_>>();
    // Applying the same tunnel allocation to the same state must reproduce its addresses.
    let start = (id as u32).wrapping_mul(0x9e37_79b9) % PAIRS;
    for offset in 0..PAIRS {
        let first = u32::from(Ipv4Addr::new(169, 254, 0, 0)) + FIRST + 2 * ((start + offset) % PAIRS);
        let pair = [Ipv4Addr::from(first), Ipv4Addr::from(first + 1)];
        if pair.iter().any(|address| used.contains(address)) { continue; }
        use crate::schema::application_kv::dsl::*;
        diesel::insert_into(application_kv).values((key.eq(format!("{PREFIX}{id}")), value.eq(serde_json::to_string(&pair).map_err(|_| invalid())?))).execute(conn)?;
        return Ok(pair);
    }
    Err(Error::RollbackTransaction)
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
