use cat4igp_shared::control::{ClientReport, OpenvpnDevice, OpenvpnEndpoint, OpenvpnReachableAddress, OpenvpnTcpCandidate, OpenvpnTcpFailure, valid_openvpn_stun_ip};
use diesel::{prelude::*, sql_types::{BigInt, Bool, Integer, Nullable, Text}};
use std::{collections::{BTreeSet, HashMap, HashSet}, net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr}};

use crate::openvpn::Link;

pub(crate) fn valid_family(family: &str) -> bool { matches!(family, "ipv4" | "ipv6" | "both") }

pub(crate) fn set_policy(conn: &mut SqliteConnection, mesh: i32, policy: Option<(&str, u16)>) -> QueryResult<()> {
    if let Some((family, mtu)) = policy {
        diesel::sql_query("INSERT INTO mesh_openvpn_policy(mesh_id,family,mtu) VALUES (?,?,?) ON CONFLICT(mesh_id) DO UPDATE SET family=excluded.family,mtu=excluded.mtu")
            .bind::<Integer, _>(mesh).bind::<Text, _>(family).bind::<Integer, _>(i32::from(mtu)).execute(conn)?;
    } else {
        diesel::sql_query("DELETE FROM mesh_openvpn_policy WHERE mesh_id=?").bind::<Integer, _>(mesh).execute(conn)?;
    }
    Ok(())
}

#[derive(QueryableByName)]
struct Id { #[diesel(sql_type = Integer)] id: i32 }

#[derive(QueryableByName)]
struct Policy {
    #[diesel(sql_type = Integer)] mesh_id: i32,
    #[diesel(sql_type = Text)] family: String,
    #[diesel(sql_type = Integer)] mtu: i32,
}

pub(crate) fn policy(conn: &mut SqliteConnection, mesh: i32) -> QueryResult<Option<(String, u16)>> {
    Ok(diesel::sql_query("SELECT mesh_id,family,mtu FROM mesh_openvpn_policy WHERE mesh_id=?")
        .bind::<Integer, _>(mesh).get_result::<Policy>(conn).optional()?.map(|row| (row.family, row.mtu as u16)))
}

pub(crate) fn policies(conn: &mut SqliteConnection) -> QueryResult<HashMap<i32, (String, u16)>> {
    Ok(diesel::sql_query("SELECT mesh_id,family,mtu FROM mesh_openvpn_policy").load::<Policy>(conn)?
        .into_iter().map(|row| (row.mesh_id, (row.family, row.mtu as u16))).collect())
}

pub(crate) fn mesh_only(conn: &mut SqliteConnection, tunnel: i32) -> QueryResult<bool> {
    Ok(diesel::sql_query("SELECT tunnel_id AS id FROM automatic_openvpn_links WHERE tunnel_id=? AND mesh_managed=1 AND manual_auto=0")
        .bind::<Integer, _>(tunnel).get_result::<Id>(conn).optional()?.is_some())
}

pub(crate) fn request_manual(conn: &mut SqliteConnection, mut peers: [i32; 2], ipv6: bool, mtu: u16, dedicated: bool) -> QueryResult<()> {
    peers.sort_unstable();
    if !dedicated {
        let compatible = diesel::sql_query("SELECT a.tunnel_id AS id FROM automatic_openvpn_links a JOIN openvpn_tunnels t ON t.id=a.tunnel_id \
            WHERE a.peer_a=? AND a.peer_b=? AND a.ipv6=? AND a.dedicated=0 AND json_extract(t.configuration,'$.mtu')=? \
            ORDER BY a.mesh_managed DESC,a.tunnel_id LIMIT 1")
            .bind::<Integer, _>(peers[0]).bind::<Integer, _>(peers[1]).bind::<Bool, _>(ipv6)
            .bind::<Integer, _>(i32::from(mtu)).get_result::<Id>(conn).optional()?;
        if let Some(link) = compatible {
            diesel::sql_query("UPDATE automatic_openvpn_links SET manual_auto=1 WHERE tunnel_id=? AND manual_auto=0")
                .bind::<Integer, _>(link.id).execute(conn)?;
            return Ok(());
        }
    }
    let id = crate::openvpn::reserve(conn, peers, mtu)?;
    insert_link(conn, id, peers, ipv6, false, false, false, dedicated)
}

pub(crate) fn delete_manual(conn: &mut SqliteConnection, id: i32) -> QueryResult<()> {
    let detached = diesel::sql_query("UPDATE automatic_openvpn_links SET manual_auto=0 WHERE tunnel_id=? AND mesh_managed=1 AND manual_auto=1")
        .bind::<Integer, _>(id).execute(conn)?;
    if detached == 0 { delete_link(conn, id)?; }
    Ok(())
}

fn delete_link(conn: &mut SqliteConnection, id: i32) -> QueryResult<()> {
    diesel::sql_query("DELETE FROM openvpn_tunnels WHERE id=?").bind::<Integer, _>(id).execute(conn)?;
    Ok(())
}

/// Reject addresses that cannot be used as a unicast dialer endpoint, even on a bad report.
pub(crate) fn sanitize(features: &mut cat4igp_shared::control::FeatureSupport) {
    if let Some(reachability) = &mut features.openvpn_reachability {
        for (slot, ipv6) in [(&mut reachability.ipv4, false), (&mut reachability.ipv6, true)] {
            *slot = slot.filter(|address| valid_address(*address, ipv6));
        }
    }
}

fn valid_address(address: OpenvpnReachableAddress, ipv6: bool) -> bool {
    if !address.configured { return valid_openvpn_stun_ip(address.ip, ipv6); }
    let ip = address.ip;
    ip.is_ipv6() == ipv6 && !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast()
        && match ip {
            IpAddr::V4(ip) => ip.octets()[0] > 0 && ip.octets()[0] < 224 && !ip.is_link_local(),
            IpAddr::V6(ip) => !ip.is_unicast_link_local() && ip.to_ipv4_mapped().is_none(),
        }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Source { ConfiguredMapping, Configured, StunTcp, Direct }

impl Source {
    fn mapped(self) -> bool { matches!(self, Self::ConfiguredMapping | Self::StunTcp) }

    fn for_mapping(configured: Option<IpAddr>, endpoint: SocketAddr) -> Self {
        if configured == Some(endpoint.ip()) { Self::ConfiguredMapping } else { Self::StunTcp }
    }
}

struct Candidate { side: usize, source: Source, local_port: u16, endpoint: SocketAddr }

pub(crate) fn valid_mapping(mapping: OpenvpnTcpCandidate, ipv6: bool) -> bool {
    mapping.local_port != 0 && mapping.endpoint.port() != 0 && valid_openvpn_stun_ip(mapping.endpoint.ip(), ipv6)
        && !matches!(mapping.endpoint, SocketAddr::V6(addr) if addr.scope_id() != 0 || addr.flowinfo() != 0)
}

#[derive(QueryableByName)]
struct FailedEndpoint { #[diesel(sql_type = Text)] endpoint: String }

fn failed_endpoints(conn: &mut SqliteConnection, id: i32, now: i64) -> QueryResult<HashSet<SocketAddr>> {
    Ok(diesel::sql_query("SELECT endpoint FROM openvpn_failed_endpoints WHERE tunnel_id=? AND retry_after>?")
        .bind::<Integer, _>(id).bind::<BigInt, _>(now).load::<FailedEndpoint>(conn)?
        .into_iter().filter_map(|row| row.endpoint.parse().ok()).collect())
}

/// A report can only fail its own current, active managed dialer endpoint.
pub(crate) fn record_tcp_failures(conn: &mut SqliteConnection, node: i32, failures: &[OpenvpnTcpFailure], now: i64) -> QueryResult<()> {
    if failures.is_empty() { return Ok(()); }
    diesel::sql_query("DELETE FROM openvpn_failed_endpoints WHERE retry_after<=?").bind::<BigInt, _>(now).execute(conn)?;
    for &failure in failures {
        diesel::sql_query("INSERT OR IGNORE INTO openvpn_failed_endpoints(tunnel_id,endpoint,retry_after) \
            SELECT t.id,?1,?2 FROM openvpn_tunnels t JOIN automatic_openvpn_links m ON m.tunnel_id=t.id \
            WHERE t.id=?3 AND t.dialer_node_id=?4 AND m.active=1 AND json_extract(t.configuration,'$.endpoint')=?1")
            .bind::<Text, _>(failure.endpoint.to_string()).bind::<BigInt, _>(now + 10 * 60)
            .bind::<Integer, _>(failure.tunnel_id).bind::<Integer, _>(node).execute(conn)?;
    }
    Ok(())
}

#[derive(QueryableByName)]
struct Pair {
    #[diesel(sql_type = Integer)] peer_a: i32,
    #[diesel(sql_type = Integer)] peer_b: i32,
    #[diesel(sql_type = Nullable<Integer>)] tunnel_id: Option<i32>,
    #[diesel(sql_type = Bool)] mesh_managed: bool,
    #[diesel(sql_type = Bool)] active: bool,
    #[diesel(sql_type = Bool)] ipv6: bool,
    #[diesel(sql_type = Bool)] stun_tcp: bool,
    #[diesel(sql_type = Integer)] mtu: i32,
}

#[derive(QueryableByName)]
struct MeshPair {
    #[diesel(sql_type = Integer)] peer_a: i32,
    #[diesel(sql_type = Integer)] peer_b: i32,
    #[diesel(sql_type = Bool)] ipv6: bool,
    #[diesel(sql_type = Nullable<Integer>)] wanted_mtu: Option<i32>,
    #[diesel(sql_type = Nullable<Integer>)] old_id: Option<i32>,
    #[diesel(sql_type = Bool)] old_active: bool,
    #[diesel(sql_type = Bool)] old_manual: bool,
    #[diesel(sql_type = Nullable<Integer>)] compatible_manual: Option<i32>,
}

const MESH_OWNERSHIP: &str = "WITH wanted AS (\
    SELECT a.node_id AS peer_a, b.node_id AS peer_b, f.ipv6, MIN(p.mtu) AS mtu \
    FROM mesh_openvpn_policy p JOIN mesh_groups m ON m.id=p.mesh_id \
    JOIN mesh_group_memberships a ON a.mesh_group_id=m.id \
    JOIN mesh_group_memberships b ON b.mesh_group_id=m.id AND a.node_id<b.node_id \
    JOIN (SELECT 0 AS ipv6,'ipv4' AS family UNION ALL SELECT 1,'ipv6') f ON p.family='both' OR p.family=f.family \
    WHERE (m.topology='full' OR a.mesh_group<>b.mesh_group) \
    AND (?1 IS NULL OR a.node_id=?1 OR b.node_id=?1) GROUP BY a.node_id,b.node_id,f.ipv6) \
    SELECT w.peer_a,w.peer_b,w.ipv6,w.mtu AS wanted_mtu,l.tunnel_id AS old_id, \
        COALESCE(l.active,0) AS old_active,COALESCE(l.manual_auto,0) AS old_manual, \
        CASE WHEN json_extract(t.configuration,'$.mtu') IS NOT w.mtu THEN (\
            SELECT a.tunnel_id FROM automatic_openvpn_links a JOIN openvpn_tunnels e ON e.id=a.tunnel_id \
            WHERE a.peer_a=w.peer_a AND a.peer_b=w.peer_b AND a.ipv6=w.ipv6 AND a.dedicated=0 AND a.manual_auto=1 \
            AND json_extract(e.configuration,'$.mtu')=w.mtu ORDER BY a.tunnel_id LIMIT 1) END AS compatible_manual \
    FROM wanted w LEFT JOIN automatic_openvpn_links l ON l.peer_a=w.peer_a AND l.peer_b=w.peer_b AND l.ipv6=w.ipv6 AND l.mesh_managed=1 \
    LEFT JOIN openvpn_tunnels t ON t.id=l.tunnel_id \
    WHERE l.tunnel_id IS NULL OR json_extract(t.configuration,'$.mtu')<>w.mtu \
    UNION ALL SELECT l.peer_a,l.peer_b,l.ipv6,NULL,l.tunnel_id,l.active,l.manual_auto,NULL FROM automatic_openvpn_links l \
    WHERE l.mesh_managed=1 AND (?1 IS NULL OR l.peer_a=?1 OR l.peer_b=?1) \
    AND NOT EXISTS(SELECT 1 FROM wanted w WHERE w.peer_a=l.peer_a AND w.peer_b=l.peer_b AND w.ipv6=l.ipv6)";

/// Update mesh attachments before planning transports, so a shared row keeps its manual MTU
/// and identity even when the mesh selects a different effective MTU or no longer needs it.
fn reconcile_mesh_ownership(conn: &mut SqliteConnection, node: Option<i32>, affected: &mut BTreeSet<i32>)
    -> QueryResult<(Vec<Pair>, HashMap<i32, i32>)> {
    let mut create = Vec::new();
    let mut change_mtu = HashMap::new();
    for row in diesel::sql_query(MESH_OWNERSHIP).bind::<Nullable<Integer>, _>(node).load::<MeshPair>(conn)? {
        if let Some(id) = row.old_id {
            if let Some(mtu) = row.wanted_mtu && row.compatible_manual.is_none() && !row.old_manual {
                change_mtu.insert(id, mtu);
                continue;
            }
            if row.old_manual {
                diesel::sql_query("UPDATE automatic_openvpn_links SET mesh_managed=0 WHERE tunnel_id=?")
                    .bind::<Integer, _>(id).execute(conn)?;
            } else {
                delete_link(conn, id)?;
                if row.old_active { affected.extend([row.peer_a, row.peer_b]); }
            }
        }
        if let Some(id) = row.compatible_manual {
            diesel::sql_query("UPDATE automatic_openvpn_links SET mesh_managed=1 WHERE tunnel_id=?")
                .bind::<Integer, _>(id).execute(conn)?;
        } else if let Some(mtu) = row.wanted_mtu {
            create.push(Pair { peer_a: row.peer_a, peer_b: row.peer_b, tunnel_id: None, mesh_managed: true,
                active: false, ipv6: row.ipv6, stun_tcp: false, mtu });
        }
    }
    Ok((create, change_mtu))
}

/// Caller holds a write transaction and publishes revisions for changed nodes.
pub(crate) fn reconcile(conn: &mut SqliteConnection, node: Option<i32>, at: chrono::NaiveDateTime) -> QueryResult<BTreeSet<i32>> {
    let now = at.and_utc().timestamp();
    let mut affected = BTreeSet::new();
    let (mut pairs, change_mtu) = reconcile_mesh_ownership(conn, node, &mut affected)?;
    pairs.extend(diesel::sql_query("SELECT a.peer_a,a.peer_b,a.tunnel_id,a.mesh_managed,a.active,a.ipv6,a.stun_tcp, \
        json_extract(t.configuration,'$.mtu') AS mtu FROM automatic_openvpn_links a JOIN openvpn_tunnels t ON a.tunnel_id=t.id \
        WHERE (?1 IS NULL OR a.peer_a=?1 OR a.peer_b=?1)")
        .bind::<Nullable<Integer>, _>(node).load::<Pair>(conn)?);
    pairs.sort_unstable_by_key(|row| (row.peer_a, row.peer_b, row.ipv6, !row.mesh_managed, row.tunnel_id));
    let mut features = HashMap::new();
    let mut addresses = None;
    for row in pairs {
        let peers = [row.peer_a, row.peer_b];
        let mtu = row.tunnel_id.and_then(|id| change_mtu.get(&id).copied()).unwrap_or(row.mtu) as u16;
        for peer in peers {
            if let std::collections::hash_map::Entry::Vacant(entry) = features.entry(peer) {
                entry.insert(crate::db::client_report(conn, peer)?.unwrap_or_default());
            }
        }
        let reports: [&ClientReport; 2] = peers.each_ref().map(|peer| &features[peer]);
        let pins = reports.map(|report| report.features.openvpn_fingerprint());
        let mut existing = match row.tunnel_id {
            Some(id) => crate::openvpn::load(conn, id)?,
            None => None,
        };
        let blocked = match row.tunnel_id {
            Some(id) => failed_endpoints(conn, id, now)?,
            None => HashSet::new(),
        };
        let mut candidates = Vec::new();
        if let [Some(pin_a), Some(pin_b)] = pins && pin_a != pin_b {
            for (side, report) in reports.iter().enumerate() {
                let previous = existing.as_ref().filter(|(_, listener, _, _)| *listener == peers[side]);
                let previous_bind = previous.map(|(_, _, _, link)| link.listener_bind);
                let reusable = previous_bind.filter(|bind| reusable_port(report, *bind, row.active)).map(|bind| bind.port());
                let reachability = report.features.openvpn_reachability.and_then(|r| if row.ipv6 { r.ipv6 } else { r.ipv4 });
                let configured = reachability.filter(|a| a.configured).map(|a| a.ip);
                let ports = report.openvpn_listener_ports.as_ref();
                if row.active && row.stun_tcp && let Some((_, _, _, link)) = previous
                    && let OpenvpnEndpoint::Ip(endpoint) = link.endpoint
                    && reusable.is_some() && !blocked.contains(&endpoint) {
                    candidates.push(Candidate { side, source: Source::for_mapping(configured, endpoint), local_port: link.listener_bind.port(), endpoint });
                }
                if let Some(ports) = ports {
                    let tcp = if row.ipv6 { &ports.tcp_ipv6 } else { &ports.tcp_ipv4 };
                    let offers = if row.ipv6 { &ports.ipv6 } else { &ports.ipv4 };
                    for &mapping in tcp {
                        if valid_mapping(mapping, row.ipv6) && !blocked.contains(&mapping.endpoint)
                            && !ports.unavailable.contains(&mapping.local_port)
                            && (offers.contains(&mapping.local_port) || reusable == Some(mapping.local_port)) {
                            candidates.push(Candidate { side, source: Source::for_mapping(configured, mapping.endpoint), local_port: mapping.local_port, endpoint: mapping.endpoint });
                        }
                    }
                }
                if let Some(address) = reachability.filter(|a| valid_address(*a, row.ipv6)) {
                    let source = if address.configured { Source::Configured } else { Source::Direct };
                    if let Some(port) = reusable {
                        let endpoint = SocketAddr::new(address.ip, port);
                        if !blocked.contains(&endpoint) { candidates.push(Candidate { side, source, local_port: port, endpoint }); }
                    }
                    if let Some(ports) = ports {
                        let offers = if row.ipv6 { &ports.ipv6 } else { &ports.ipv4 };
                        candidates.extend(offers.iter().copied().filter_map(|port| {
                            let endpoint = SocketAddr::new(address.ip, port);
                            (port != 0 && !ports.unavailable.contains(&port) && !blocked.contains(&endpoint))
                                .then_some(Candidate { side, source, local_port: port, endpoint })
                        }));
                    }
                }
            }
        }
        candidates.sort_by_key(|c| {
            let current = existing.as_ref().is_some_and(|(_, listener, _, link)| *listener == peers[c.side]
                && link.listener_bind.port() == c.local_port && link.endpoint == OpenvpnEndpoint::Ip(c.endpoint));
            (c.source, !current, c.side, c.local_port, c.endpoint)
        });
        let mut selected = false;
        let mut occupied = [None, None];
        for Candidate { side, source, local_port: port, endpoint } in candidates {
            let listener = peers[side];
            let dialer = peers[1 - side];
            let bind = SocketAddr::new(if row.ipv6 { Ipv6Addr::UNSPECIFIED.into() } else { Ipv4Addr::UNSPECIFIED.into() }, port);
            let endpoint = OpenvpnEndpoint::Ip(endpoint);
            let stun_tcp = source.mapped();
            if let Some((id, old_listener, _, link)) = &existing
                && *old_listener == listener && link.listener_bind == bind && link.endpoint == endpoint {
                if !row.active || row.stun_tcp != stun_tcp { update_state(conn, *id, true, stun_tcp)?; }
                let mtu_changed = link.mtu != mtu;
                if mtu_changed { crate::openvpn::update_managed_mtu(conn, *id, mtu)?; }
                if !row.active || mtu_changed { affected.extend(peers); }
                selected = true;
                break;
            }
            if occupied[side].is_none() { occupied[side] = Some(used_ports(conn, listener)?); }
            let own = existing.as_ref().is_some_and(|(_, old_listener, _, link)| *old_listener == listener && link.listener_bind.port() == port);
            if !own && occupied[side].as_ref().unwrap().contains(&port) { continue; }
            let (mut link, id) = if let Some((id, old_listener, _, link)) = existing.take() {
                let mut link = link;
                if old_listener != listener {
                    std::mem::swap(&mut link.listener_address, &mut link.dialer_address);
                    std::mem::swap(&mut link.listener_fingerprint, &mut link.dialer_fingerprint);
                }
                (link, Some(id))
            } else {
                let [a, b] = if let Some(id) = row.tunnel_id {
                    crate::openvpn::reserved_addresses(conn, id)?
                } else {
                    if addresses.is_none() { addresses = Some(crate::wireguard_ipv4::LinkPool::load(conn)?); }
                    let Some(pair) = addresses.as_mut().unwrap().take(0) else { break };
                    pair
                };
                let pair = if side == 0 { [a, b] } else { [b, a] };
                let pins = pins.map(|pin| pin.expect("candidate requires two pins"));
                (Link { listener_bind: bind, endpoint: endpoint.clone(),
                    device: OpenvpnDevice::Tun, listener_address: pair[0], dialer_address: pair[1],
                    listener_fingerprint: pins[side], dialer_fingerprint: pins[1 - side], mtu }, row.tunnel_id)
            };
            link.listener_bind = bind;
            link.endpoint = endpoint;
            link.mtu = mtu;
            if let Some(id) = id {
                crate::openvpn::update_managed_endpoint(conn, id, listener, dialer, &link)?;
                update_state(conn, id, true, stun_tcp)?;
            } else {
                let id = crate::openvpn::insert(conn, listener, dialer, &link)?;
                insert_link(conn, id, peers, row.ipv6, true, stun_tcp, true, false)?;
            }
            affected.extend(peers);
            selected = true;
            break;
        }
        if !selected && let Some(id) = row.tunnel_id {
            if row.mtu != i32::from(mtu) { crate::openvpn::update_managed_mtu(conn, id, mtu)?; }
            if row.active {
                update_state(conn, id, false, row.stun_tcp)?;
                affected.extend(peers);
            }
        }
    }
    Ok(affected)
}

fn insert_link(conn: &mut SqliteConnection, id: i32, peers: [i32; 2], ipv6: bool,
    active: bool, stun_tcp: bool, mesh_managed: bool, dedicated: bool) -> QueryResult<()> {
    diesel::sql_query("INSERT INTO automatic_openvpn_links(tunnel_id,peer_a,peer_b,ipv6,active,stun_tcp,mesh_managed,manual_auto,dedicated) \
        VALUES (?,?,?,?,?,?,?,?,?)")
        .bind::<Integer, _>(id).bind::<Integer, _>(peers[0]).bind::<Integer, _>(peers[1])
        .bind::<Bool, _>(ipv6).bind::<Bool, _>(active).bind::<Bool, _>(stun_tcp)
        .bind::<Bool, _>(mesh_managed).bind::<Bool, _>(!mesh_managed).bind::<Bool, _>(dedicated).execute(conn)?;
    Ok(())
}

fn update_state(conn: &mut SqliteConnection, id: i32, active: bool, stun_tcp: bool) -> QueryResult<()> {
    diesel::sql_query("UPDATE automatic_openvpn_links SET active=?,stun_tcp=? WHERE tunnel_id=?")
        .bind::<Bool, _>(active).bind::<Bool, _>(stun_tcp).bind::<Integer, _>(id).execute(conn)?;
    Ok(())
}

fn reusable_port(report: &ClientReport, bind: SocketAddr, active: bool) -> bool {
    let Some(ports) = report.openvpn_listener_ports.as_ref() else { return active; };
    let port = bind.port();
    let offers = if bind.is_ipv6() { &ports.ipv6 } else { &ports.ipv4 };
    !ports.unavailable.contains(&port) && (active || offers.contains(&port))
}

fn used_ports(conn: &mut SqliteConnection, listener: i32) -> QueryResult<HashSet<u16>> {
    Ok(diesel::sql_query("SELECT listener_port AS id FROM openvpn_tunnels WHERE listener_node_id=? AND listener_port IS NOT NULL")
        .bind::<Integer, _>(listener).load::<Id>(conn)?.into_iter().map(|row| row.id as u16).collect())
}

