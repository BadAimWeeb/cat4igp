use cat4igp_shared::control::{OpenvpnDevice, OpenvpnEndpoint, OpenvpnFingerprint, OpenvpnTransport, OpenvpnTunnelInfo};
use diesel::{prelude::*, sql_types::{Bool, Integer, Text}};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, SocketAddr};

type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Link<Pin = OpenvpnFingerprint> {
    pub listener_bind: SocketAddr,
    pub endpoint: OpenvpnEndpoint,
    pub device: OpenvpnDevice,
    pub listener_address: Ipv4Addr,
    pub dialer_address: Ipv4Addr,
    pub listener_fingerprint: Pin,
    pub dialer_fingerprint: Pin,
    pub mtu: u16,
}

#[derive(Serialize, Deserialize)]
struct PendingLink {
    listener_address: Ipv4Addr,
    dialer_address: Ipv4Addr,
    mtu: u16,
}

#[derive(QueryableByName)]
struct Row {
    #[diesel(sql_type = Integer)] id: i32,
    #[diesel(sql_type = Integer)] listener_node_id: i32,
    #[diesel(sql_type = Integer)] dialer_node_id: i32,
    #[diesel(sql_type = Text)] configuration: String,
}

pub(crate) type PinPair = [OpenvpnFingerprint; 2];

fn checked_pins(conn: &mut SqliteConnection, nodes: [i32; 2], expected: [Option<OpenvpnFingerprint>; 2])
    -> QueryResult<Result<PinPair, &'static str>>
{
    let pin = |conn: &mut SqliteConnection, node| -> QueryResult<_> {
        Ok(crate::db::feature_support(conn, node)?.and_then(|features| features.openvpn_fingerprint()))
    };
    let (Some(listener), Some(dialer)) = (pin(conn, nodes[0])?, pin(conn, nodes[1])?) else {
        return Ok(Err("both nodes must report an OpenVPN certificate fingerprint"));
    };
    if listener == dialer { return Ok(Err("OpenVPN peers must use different certificates")); }
    let pins = [listener, dialer];
    if expected.into_iter().zip(pins).any(|(expected, pin)| expected.is_some_and(|value| value != pin)) {
        return Ok(Err("reported OpenVPN fingerprints changed; refresh inventory and confirm again"));
    }
    Ok(Ok(pins))
}

impl Link<Option<OpenvpnFingerprint>> {
    pub(crate) fn resolve(&self, conn: &mut SqliteConnection, listener: i32, dialer: i32) -> Result<Result<Link, &'static str>, Error> {
        if listener == dialer || listener <= 0 || dialer <= 0 { return Ok(Err("OpenVPN requires two distinct nodes")); }
        let [listener_fingerprint, dialer_fingerprint] = match checked_pins(conn, [listener, dialer], [self.listener_fingerprint, self.dialer_fingerprint])? {
            Ok(pins) => pins,
            Err(error) => return Ok(Err(error)),
        };
        let link = Link { listener_bind: self.listener_bind, endpoint: self.endpoint.clone(), device: self.device,
            listener_address: self.listener_address, dialer_address: self.dialer_address, listener_fingerprint, dialer_fingerprint, mtu: self.mtu };
        Ok(validate(conn, listener, dialer, &link)?.map(|()| link))
    }
}

impl Link {
    fn side(&self, id: i32, peer: i32, listener: bool) -> OpenvpnTunnelInfo {
        let (transport, local_address, peer_address, peer_fingerprint) = if listener {
            (OpenvpnTransport::Listener { bind: self.listener_bind }, self.listener_address, self.dialer_address, self.dialer_fingerprint)
        } else {
            let transport = match &self.endpoint {
                OpenvpnEndpoint::Ip(remote) => OpenvpnTransport::Dialer { remote: *remote },
                OpenvpnEndpoint::Dns { hostname, port } => OpenvpnTransport::DnsDialer {
                    hostname: hostname.clone(), port: *port, ipv6: self.listener_bind.is_ipv6(),
                },
            };
            (transport, self.dialer_address, self.listener_address, self.listener_fingerprint)
        };
        OpenvpnTunnelInfo { tunnel_id: id, peer_node_id: peer, transport, device: self.device, local_address, peer_address, peer_fingerprint, mtu: self.mtu }
    }
}

fn validate(conn: &mut SqliteConnection, listener: i32, dialer: i32, link: &Link) -> Result<Result<(), &'static str>, Error> {
    if let OpenvpnEndpoint::Ip(endpoint) = &link.endpoint
        && link.listener_bind.is_ipv4() != endpoint.is_ipv4() {
        return Ok(Err("OpenVPN listener and endpoint address families must match"));
    }
    if matches!(&link.endpoint, OpenvpnEndpoint::Dns { .. })
        && !crate::db::feature_support(conn, dialer)?.is_some_and(|features| features.openvpn_dns) {
        return Ok(Err("the OpenVPN dialer does not support DNS hostnames; use an IP address or upgrade the dialer"));
    }
    for (node, listener_side) in [(listener, false), (dialer, true)] {
        if let Err(error) = link.side(1, node, listener_side).validate() { return Ok(Err(error)); }
    }
    if diesel::sql_query("SELECT id,listener_node_id,dialer_node_id,configuration FROM openvpn_tunnels WHERE listener_node_id=? AND listener_port=?")
        .bind::<Integer,_>(listener).bind::<Integer,_>(i32::from(link.listener_bind.port())).get_result::<Row>(conn).optional()?.is_some()
    { return Ok(Err("OpenVPN listener TCP port is already allocated on this node")); }
    let pair = [link.listener_address, link.dialer_address];
    if pair[0].is_link_local() && !crate::wireguard_ipv4::LinkPool::load(conn)?.is_free(pair) {
        return Ok(Err("OpenVPN link address pair is already reserved in the shared link-local pool"));
    }
    for node in [listener, dialer] {
        if node_links(conn, node, true)?.iter().any(|t| pair.contains(&t.local_address) || pair.contains(&t.peer_address)) {
            return Ok(Err("OpenVPN link address pair is already used on this node"));
        }
    }
    Ok(Ok(()))
}

pub(crate) fn insert(conn: &mut SqliteConnection, listener: i32, dialer: i32, link: &Link) -> QueryResult<i32> {
    let id = crate::db::next_management_id(conn, "tunnel")?;
    diesel::sql_query("INSERT INTO openvpn_tunnels VALUES (?, ?, ?, ?, ?)")
        .bind::<Integer,_>(id).bind::<Integer,_>(listener).bind::<Integer,_>(dialer)
        .bind::<Integer,_>(i32::from(link.listener_bind.port()))
        .bind::<Text,_>(encode(link)?).execute(conn)?;
    Ok(id)
}

pub(crate) fn reserve(conn: &mut SqliteConnection, peers: [i32; 2], mtu: u16) -> QueryResult<i32> {
    let [listener_address, dialer_address] = crate::wireguard_ipv4::LinkPool::load(conn)?
        .take(0).ok_or(diesel::result::Error::RollbackTransaction)?;
    let pending = PendingLink { listener_address, dialer_address, mtu };
    let configuration = serde_json::to_string(&pending)
        .map_err(|e| diesel::result::Error::SerializationError(Box::new(e)))?;
    let id = crate::db::next_management_id(conn, "tunnel")?;
    diesel::sql_query("INSERT INTO openvpn_tunnels VALUES (?, ?, ?, NULL, ?)")
        .bind::<Integer, _>(id).bind::<Integer, _>(peers[0]).bind::<Integer, _>(peers[1])
        .bind::<Text, _>(configuration).execute(conn)?;
    Ok(id)
}

pub(crate) fn exists(conn: &mut SqliteConnection, id: i32) -> QueryResult<bool> {
    #[derive(QueryableByName)]
    struct Exists { #[diesel(sql_type = Bool)] present: bool }
    Ok(diesel::sql_query("SELECT EXISTS(SELECT 1 FROM openvpn_tunnels WHERE id=?) AS present")
        .bind::<Integer, _>(id).get_result::<Exists>(conn)?.present)
}

fn encode(link: &Link) -> QueryResult<String> {
    serde_json::to_string(link).map_err(|e| diesel::result::Error::SerializationError(Box::new(e)))
}

pub(crate) fn load(conn: &mut SqliteConnection, id: i32) -> QueryResult<Option<(i32, i32, i32, Link)>> {
    diesel::sql_query("SELECT id,listener_node_id,dialer_node_id,configuration FROM openvpn_tunnels WHERE id=? AND listener_port IS NOT NULL")
        .bind::<Integer, _>(id).get_result::<Row>(conn).optional()?.map(decode).transpose()
}

pub(crate) fn reserved_addresses(conn: &mut SqliteConnection, id: i32) -> QueryResult<[Ipv4Addr; 2]> {
    let row = diesel::sql_query("SELECT id,listener_node_id,dialer_node_id,configuration FROM openvpn_tunnels WHERE id=?")
        .bind::<Integer, _>(id).get_result::<Row>(conn)?;
    let link: PendingLink = decode_configuration(&row.configuration)?;
    Ok([link.listener_address, link.dialer_address])
}

pub(crate) fn update_managed_endpoint(conn: &mut SqliteConnection, id: i32, listener: i32, dialer: i32, link: &Link) -> QueryResult<()> {
    diesel::sql_query("UPDATE openvpn_tunnels SET listener_node_id=?,dialer_node_id=?,listener_port=?,configuration=? WHERE id=?")
        .bind::<Integer, _>(listener).bind::<Integer, _>(dialer).bind::<Integer, _>(i32::from(link.listener_bind.port()))
        .bind::<Text, _>(encode(link)?).bind::<Integer, _>(id).execute(conn)?;
    Ok(())
}

pub(crate) fn update_managed_mtu(conn: &mut SqliteConnection, id: i32, mtu: u16) -> QueryResult<()> {
    diesel::sql_query("UPDATE openvpn_tunnels SET configuration=json_set(configuration,'$.mtu',?) WHERE id=?")
        .bind::<Integer, _>(i32::from(mtu)).bind::<Integer, _>(id).execute(conn)?;
    Ok(())
}

fn decode_configuration<T: serde::de::DeserializeOwned>(configuration: &str) -> QueryResult<T> {
    serde_json::from_str(configuration).map_err(|e| diesel::result::Error::DeserializationError(Box::new(e)))
}

fn decode(row: Row) -> QueryResult<(i32, i32, i32, Link)> {
    Ok((row.id, row.listener_node_id, row.dialer_node_id, decode_configuration(&row.configuration)?))
}

pub(crate) fn snapshot(conn: &mut SqliteConnection, node: i32) -> QueryResult<Vec<OpenvpnTunnelInfo>> {
    node_links(conn, node, false)
}

fn node_links(conn: &mut SqliteConnection, node: i32, include_pending: bool) -> QueryResult<Vec<OpenvpnTunnelInfo>> {
    diesel::sql_query("SELECT o.id,o.listener_node_id,o.dialer_node_id,o.configuration FROM openvpn_tunnels o \
        LEFT JOIN automatic_openvpn_links m ON m.tunnel_id=o.id WHERE (o.listener_node_id=?1 OR o.dialer_node_id=?1) \
        AND o.listener_port IS NOT NULL AND (?2 OR m.tunnel_id IS NULL OR m.active=1) ORDER BY o.id")
        .bind::<Integer,_>(node).bind::<Bool, _>(include_pending).load::<Row>(conn)?.into_iter().map(|row| {
            let (id, listener, dialer, link) = decode(row)?;
            Ok(if listener == node { link.side(id, dialer, true) } else { link.side(id, listener, false) })
        }).collect()
}

pub(crate) fn confirmed_pin_update(conn: &mut SqliteConnection, id: i32, expected: PinPair) -> Result<Result<Link, &'static str>, Error> {
    let Some((_, listener, dialer, mut link)) = load(conn, id)? else {
        return Ok(Err(if exists(conn, id)? { "OpenVPN tunnel has no selected endpoint yet" } else { "OpenVPN tunnel not found" }));
    };
    match checked_pins(conn, [listener, dialer], expected.map(Some))? {
        Ok([listener_pin, dialer_pin]) => {
            link.listener_fingerprint = listener_pin;
            link.dialer_fingerprint = dialer_pin;
            Ok(Ok(link))
        }
        Err(error) => Ok(Err(error)),
    }
}

pub(crate) fn save_pin_update(conn: &mut SqliteConnection, id: i32, link: &Link) -> Result<(), Error> {
    diesel::sql_query("UPDATE openvpn_tunnels SET configuration=? WHERE id=?")
        .bind::<Text,_>(serde_json::to_string(link)?).bind::<Integer,_>(id).execute(conn)?;
    Ok(())
}

pub(crate) fn inventory(conn: &mut SqliteConnection) -> Result<Vec<serde_json::Value>, Error> {
    #[derive(QueryableByName)]
    struct InventoryRow {
        #[diesel(embed)] tunnel: Row,
        #[diesel(sql_type = Bool)] mesh_managed: bool,
        #[diesel(sql_type = Bool)] manual_auto: bool,
        #[diesel(sql_type = Bool)] pending_endpoint: bool,
        #[diesel(sql_type = Bool)] endpoint_ipv6: bool,
        #[diesel(sql_type = Bool)] unassigned: bool,
    }
    diesel::sql_query("SELECT o.id,o.listener_node_id,o.dialer_node_id,o.configuration, \
        COALESCE(m.mesh_managed,0) AS mesh_managed,COALESCE(m.manual_auto,0) AS manual_auto, \
        COALESCE(m.active=0,0) AS pending_endpoint,o.listener_port IS NULL AS unassigned, \
        COALESCE(m.ipv6,substr(json_extract(o.configuration,'$.listener_bind'),1,1)='[') AS endpoint_ipv6 \
        FROM openvpn_tunnels o LEFT JOIN automatic_openvpn_links m ON m.tunnel_id=o.id ORDER BY o.id")
        .load::<InventoryRow>(conn)?.into_iter().map(|row| {
            let Row { id, listener_node_id, dialer_node_id, configuration } = row.tunnel;
            let (bind, endpoint, device, [listener_address, dialer_address], pins, mtu) = if row.unassigned {
                let pending: PendingLink = decode_configuration(&configuration)?;
                (None, None, OpenvpnDevice::Tun, [pending.listener_address, pending.dialer_address], [None; 2], pending.mtu)
            } else {
                let link: Link = decode_configuration(&configuration)?;
                (Some(link.listener_bind), Some(link.endpoint), link.device, [link.listener_address, link.dialer_address],
                    [Some(link.listener_fingerprint), Some(link.dialer_fingerprint)], link.mtu)
            };
            Ok(serde_json::json!({"id":id,"listener_node_id":listener_node_id,"dialer_node_id":dialer_node_id,
                "listener_bind":bind,"endpoint":endpoint,"device":device,"listener_address":listener_address,"dialer_address":dialer_address,"mtu":mtu,
                "listener_fingerprint":pins[0],"dialer_fingerprint":pins[1],"mesh_managed":row.mesh_managed,"manual_auto":row.manual_auto,
                "pending_endpoint":row.pending_endpoint,"endpoint_ipv6":row.endpoint_ipv6}))
        }).collect()
}

#[cfg(test)]
#[test]
fn openvpn_metadata_is_scoped_and_revoked() {
    use crate::admin::{Action, Mutation, apply};
    use crate::{control_response, identity};
    use cat4igp_shared::control::{ControlRequest, ControlResponse, FeatureSupport, OpenvpnSupport};
    use diesel::connection::SimpleConnection;
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    crate::db::migrate(&mut conn, true).unwrap();
    conn.batch_execute("INSERT INTO nodes(id,name,auth_key) VALUES(1,'listener','a'),(2,'dialer','b'),(3,'other','c');
        INSERT INTO node_control_identities(node_id,peer_id,signing_key,encryption_key) SELECT id,auth_key,auth_key,auth_key FROM nodes;").unwrap();
    let controller = identity::Keypair::generate_ed25519();
    let peers: [_; 2] = std::array::from_fn(|_| identity::Keypair::generate_ed25519().public().to_peer_id());
    for (i, peer) in peers.iter().enumerate() {
        diesel::sql_query("UPDATE node_control_identities SET peer_id=? WHERE node_id=?")
            .bind::<Text,_>(peer.to_string()).bind::<Integer,_>(i as i32 + 1).execute(&mut conn).unwrap();
    }
    let report = |conn: &mut SqliteConnection, peer: &libp2p::PeerId, fingerprint| {
        control_response(conn, peer, "", &controller, "test", ControlRequest::Features(cat4igp_shared::control::ClientReport {
            features: FeatureSupport { openvpn: Some(OpenvpnSupport::Client { fingerprint }), openvpn_dns: true, ..Default::default() },
            client_version: Some("0.2.1".into()),
            openvpn_listener_ports: None,
        }))
    };
    let pins = [OpenvpnFingerprint([1; 32]), OpenvpnFingerprint([2; 32])];
    assert!(matches!(report(&mut conn, &controller.public().to_peer_id(), pins[0]).0, ControlResponse::Rejected(_)));
    assert!(crate::db::feature_support(&mut conn, 1).unwrap().is_none());
    let link = Link {
        listener_bind: "0.0.0.0:11194".parse().unwrap(), endpoint: "192.0.2.5:443".parse().unwrap(),
        device: OpenvpnDevice::Tap, listener_address: "192.0.2.100".parse().unwrap(), dialer_address: "192.0.2.101".parse().unwrap(),
        listener_fingerprint: None, dialer_fingerprint: None, mtu: 1500,
    };
    let create = Action::CreateOpenvpnTunnel { listener_node_id: 1, dialer_node_id: 2, link: link.clone() };
    let command = |id: &str, action| Mutation { request_id: id.into(), applied_at: chrono::Utc::now().naive_utc(), action };
    assert!(apply(&mut conn, &command("unsupported", create.clone())).unwrap().is_err());
    for (peer, pin) in peers.iter().zip(pins) {
        let (response, pushes) = report(&mut conn, peer, pin);
        assert!(matches!(response, ControlResponse::Features(reply) if reply.features.openvpn == Some(OpenvpnSupport::Controller)));
        assert!(pushes.is_empty());
    }
    assert_eq!(crate::db::client_report(&mut conn, 1).unwrap().unwrap().client_version.as_deref(), Some("0.2.1"));
    let mut dns = link.clone();
    dns.endpoint = "vpn.example.com:443".parse().unwrap();
    let mut legacy = crate::db::feature_support(&mut conn, 2).unwrap().unwrap();
    legacy.openvpn_dns = false;
    crate::db::set_feature_support(&mut conn, 2, legacy).unwrap();
    assert!(apply(&mut conn, &command("legacy-dns", Action::CreateOpenvpnTunnel { listener_node_id: 1, dialer_node_id: 2, link: dns.clone() })).unwrap().unwrap_err().contains("does not support DNS"));
    report(&mut conn, &peers[1], pins[1]);
    let mut stale = link.clone();
    stale.listener_fingerprint = Some(OpenvpnFingerprint([99; 32]));
    assert!(apply(&mut conn, &command("stale-create", Action::CreateOpenvpnTunnel { listener_node_id: 1, dialer_node_id: 2, link: stale })).unwrap().is_err());
    let mut oversized = dns.clone();
    oversized.mtu = 9001;
    assert!(apply(&mut conn, &command("oversized", Action::CreateOpenvpnTunnel { listener_node_id: 1, dialer_node_id: 2, link: oversized })).unwrap().unwrap_err().contains("9000"));
    dns.mtu = 9000;
    let request = command("create", Action::CreateOpenvpnTunnel { listener_node_id: 1, dialer_node_id: 2, link: dns });
    let receipt = apply(&mut conn, &request).unwrap().unwrap().unwrap();
    assert_eq!(serde_json::from_str::<serde_json::Value>(&receipt).unwrap()["affected_nodes"], serde_json::json!([1, 2]));
    assert_eq!(apply(&mut conn, &request).unwrap(), Ok(Some(receipt)));
    assert_eq!(snapshot(&mut conn, 1).unwrap()[0].peer_fingerprint, pins[1]);
    assert_eq!(snapshot(&mut conn, 2).unwrap()[0].peer_fingerprint, pins[0]);
    for node in [1, 2] { assert_eq!(snapshot(&mut conn, node).unwrap()[0].mtu, 9000); }
    assert!(matches!(&snapshot(&mut conn, 2).unwrap()[0].transport, OpenvpnTransport::DnsDialer { hostname, port: 443, ipv6: false } if hostname == "vpn.example.com"));
    assert_eq!(inventory(&mut conn).unwrap()[0]["endpoint"], "vpn.example.com:443");
    let rotated = OpenvpnFingerprint([3; 32]);
    let before = crate::db::control_identity_for_node(&mut conn, 2).unwrap().topology_revision;
    assert!(matches!(report(&mut conn, &peers[0], rotated).0, ControlResponse::Features(_)));
    assert_eq!(crate::db::control_identity_for_node(&mut conn, 2).unwrap().topology_revision, before);
    assert_eq!(snapshot(&mut conn, 2).unwrap()[0].peer_fingerprint, pins[0]);
    assert_eq!(inventory(&mut conn).unwrap()[0]["listener_fingerprint"], pins[0].to_string());
    assert!(apply(&mut conn, &command("stale-confirmation", Action::UpdateOpenvpnPins { id: 1, fingerprints: pins })).unwrap().is_err());
    let receipt = apply(&mut conn, &command("approve", Action::UpdateOpenvpnPins { id: 1, fingerprints: [rotated, pins[1]] }))
        .unwrap().unwrap().unwrap();
    assert_eq!(serde_json::from_str::<serde_json::Value>(&receipt).unwrap()["affected_nodes"], serde_json::json!([2]));
    assert_eq!(snapshot(&mut conn, 2).unwrap()[0].peer_fingerprint, rotated);
    assert_eq!(snapshot(&mut conn, 1).unwrap()[0].peer_fingerprint, pins[1]);
    assert!(snapshot(&mut conn, 3).unwrap().is_empty());
    assert!(apply(&mut conn, &command("duplicate", create)).unwrap().is_err());
    assert!(apply(&mut conn, &command("remove", Action::DeleteNode { id: 2 })).unwrap().is_ok());
    assert!(snapshot(&mut conn, 1).unwrap().is_empty());
    assert_eq!(crate::db::next_management_id(&mut conn, "tunnel").unwrap(), 2);
}

#[cfg(test)]
mod manual_tests {
    use super::*;
    use crate::{admin::{Action, Mutation, apply}, control_response, db, identity};
    use cat4igp_shared::control::{ClientReport, ControlRequest, ControlResponse, FeatureSupport, OpenvpnListenerPorts,
        OpenvpnReachability, OpenvpnReachableAddress, OpenvpnSupport, OpenvpnTcpFailure};
    use diesel::connection::SimpleConnection;
    use serde_json::{Value, json};

    fn setup() -> (SqliteConnection, [libp2p::PeerId; 2]) {
        let mut conn = SqliteConnection::establish(":memory:").unwrap();
        db::migrate(&mut conn, true).unwrap();
        conn.batch_execute("INSERT INTO nodes(id,name,auth_key) VALUES(1,'a','a'),(2,'b','b');").unwrap();
        let peers = [(); 2].map(|()| identity::Keypair::generate_ed25519().public().to_peer_id());
        for (index, peer) in peers.iter().enumerate() {
            diesel::sql_query("INSERT INTO node_control_identities(node_id,peer_id,signing_key,encryption_key) VALUES (?,?,'signing','encryption')")
                .bind::<Integer, _>(index as i32 + 1).bind::<Text, _>(peer.to_string()).execute(&mut conn).unwrap();
        }
        (conn, peers)
    }

    fn command(request: &str, action: Value) -> Mutation {
        Mutation { request_id: request.into(), action: serde_json::from_value::<Action>(action).unwrap(), applied_at: chrono::Utc::now().naive_utc() }
    }

    fn admin(conn: &mut SqliteConnection, request: &str, action: Value) -> Value {
        serde_json::from_str(&apply(conn, &command(request, action)).unwrap().unwrap().unwrap()).unwrap()
    }

    fn report(pin: u8, endpoint: Option<&str>, ports: Vec<u16>) -> ClientReport {
        ClientReport { features: FeatureSupport {
            openvpn: Some(OpenvpnSupport::Client { fingerprint: OpenvpnFingerprint([pin; 32]) }),
            openvpn_reachability: endpoint.map(|ip| OpenvpnReachability {
                ipv4: Some(OpenvpnReachableAddress { ip: ip.parse().unwrap(), configured: true }), ipv6: None,
            }), ..Default::default()
        }, openvpn_listener_ports: Some(OpenvpnListenerPorts { ipv4: ports, ..Default::default() }), ..Default::default() }
    }

    fn create(first: i32, second: i32, mtu: u16) -> Value {
        json!({"action":"create_auto_openvpn_tunnel","node_id_peer1":first,"node_id_peer2":second,"ipv6":false,"mtu":mtu})
    }

    #[test]
    fn manual_auto_openvpn_pending_failover_and_pinned_roles() {
        let (mut conn, peers) = setup();
        for (key, action) in [("identical", create(1, 1, 1500)), ("missing", create(1, 9, 1500)), ("bad-mtu", create(1, 2, 9001))] {
            assert!(apply(&mut conn, &command(key, action)).unwrap().is_err());
        }
        assert_eq!(admin(&mut conn, "pending", create(2, 1, 1500))["affected_nodes"], json!([]));
        assert_eq!(admin(&mut conn, "same-pending-reversed", create(1, 2, 1500))["affected_nodes"], json!([]));
        let rows = inventory(&mut conn).unwrap();
        assert_eq!(rows.len(), 1);
        let pending = &rows[0];
        let id = pending["id"].as_i64().unwrap() as i32;
        assert_eq!(pending["pending_endpoint"], true);
        assert_eq!(pending["manual_auto"], true);
        assert_eq!(pending["mesh_managed"], false);
        assert_eq!(pending["listener_node_id"], 1);
        assert!(pending["listener_bind"].is_null() && pending["endpoint"].is_null() && pending["dialer_fingerprint"].is_null());
        let addresses = [&pending["listener_address"], &pending["dialer_address"]].map(|addr| addr.as_str().unwrap().parse::<Ipv4Addr>().unwrap());
        assert!(addresses.iter().all(Ipv4Addr::is_link_local));
        assert!(!crate::wireguard_ipv4::LinkPool::load(&mut conn).unwrap().is_free(addresses));
        assert!(snapshot(&mut conn, 1).unwrap().is_empty());
        let controller = identity::Keypair::generate_ed25519();
        let send = |conn: &mut SqliteConnection, index: usize, report| {
            let (reply, pushes) = control_response(conn, &peers[index], "", &controller, "test", ControlRequest::Features(report));
            assert!(matches!(reply, ControlResponse::Features(_)));
            pushes.into_iter().map(|push| push.node_id).collect::<Vec<_>>()
        };
        let mut a = report(1, Some("192.0.2.1"), vec![52000]);
        let mut b = report(2, Some("192.0.2.2"), vec![52001]);
        assert!(send(&mut conn, 0, a.clone()).is_empty());
        assert_eq!(send(&mut conn, 1, b.clone()), [1, 2]);
        let old = snapshot(&mut conn, 1).unwrap().remove(0);
        assert_eq!((old.tunnel_id, old.local_address, old.peer_address), (id, addresses[0], addresses[1]));
        assert_eq!(old.transport, OpenvpnTransport::Listener { bind: "0.0.0.0:52000".parse().unwrap() });
        // Only the current dialer can fail this endpoint; role switch must not approve a new pin.
        let failure = OpenvpnTcpFailure { tunnel_id: id, endpoint: "192.0.2.1:52000".parse().unwrap() };
        a.openvpn_listener_ports.as_mut().unwrap().failed_tcp_endpoints = vec![failure];
        assert!(send(&mut conn, 0, a).is_empty());
        b.openvpn_listener_ports.as_mut().unwrap().failed_tcp_endpoints = vec![failure];
        b.features.openvpn = Some(OpenvpnSupport::Client { fingerprint: OpenvpnFingerprint([3; 32]) });
        assert_eq!(send(&mut conn, 1, b.clone()), [1, 2]);
        let shifted = snapshot(&mut conn, 1).unwrap().remove(0);
        assert_eq!(shifted.transport, OpenvpnTransport::Dialer { remote: "192.0.2.2:52001".parse().unwrap() });
        assert_eq!((shifted.tunnel_id, shifted.local_address, shifted.peer_address, shifted.peer_fingerprint),
            (id, addresses[0], addresses[1], OpenvpnFingerprint([2; 32])));
        b.features.openvpn_reachability = None;
        assert_eq!(send(&mut conn, 1, b.clone()), [1, 2]);
        assert!(send(&mut conn, 1, b).is_empty());
        assert!(snapshot(&mut conn, 1).unwrap().is_empty());
        assert_eq!(inventory(&mut conn).unwrap()[0]["pending_endpoint"], true);
        assert_eq!(send(&mut conn, 1, report(2, Some("192.0.2.2"), vec![52001])), [1, 2]);
        assert_eq!(snapshot(&mut conn, 1).unwrap(), [shifted]);
        assert_eq!(admin(&mut conn, "delete-active", json!({"action":"delete_openvpn_tunnel","id":id}))["affected_nodes"], json!([1,2]));
        assert!(inventory(&mut conn).unwrap().is_empty());
    }

    #[test]
    fn manual_auto_openvpn_mesh_sharing_dedication_and_deletion() {
        let (mut conn, _) = setup();
        let mesh = admin(&mut conn, "mesh", json!({"action":"create_mesh","name":"mesh","auto_wireguard":false,"mtu":1500}))["mesh_id"].clone();
        for (request, node) in [("join-a", 1), ("join-b", 2)] {
            admin(&mut conn, request, json!({"action":"add_membership","mesh_id":mesh,"node_id":node}));
        }
        // A manual request made before the reports and policy can be adopted by the mesh.
        admin(&mut conn, "manual", create(1, 2, 1500));
        let manual = inventory(&mut conn).unwrap()[0]["id"].clone();
        let mut duplicate = create(1, 2, 1500);
        duplicate["force_duplicate"] = true.into();
        let force = command("force", duplicate);
        let receipt = apply(&mut conn, &force).unwrap().unwrap();
        assert_eq!(apply(&mut conn, &force).unwrap(), Ok(receipt));
        admin(&mut conn, "enable", json!({"action":"update_mesh","id":mesh,"auto_openvpn":true,"openvpn_family":"ipv4"}));
        let rows = inventory(&mut conn).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["id"], manual);
        assert_eq!(rows[0]["mesh_managed"], true);
        assert_eq!(rows[1]["mesh_managed"], false);
        assert_ne!(rows[0]["listener_address"], rows[1]["listener_address"]);
        assert!(rows.iter().all(|row| row["manual_auto"] == true && row["pending_endpoint"] == true));
        let separate = rows[1]["id"].clone();
        assert_eq!(admin(&mut conn, "delete-pending", json!({"action":"delete_openvpn_tunnel","id":separate}))["affected_nodes"], json!([]));
        assert_eq!(inventory(&mut conn).unwrap().len(), 1);
        db::save_client_report(&mut conn, 1, &report(1, Some("192.0.2.1"), vec![52000, 52001])).unwrap();
        db::save_client_report(&mut conn, 2, &report(2, None, vec![])).unwrap();
        admin(&mut conn, "change-mtu", json!({"action":"update_mesh","id":mesh,"openvpn_mtu":1600}));
        let split = inventory(&mut conn).unwrap();
        assert_eq!(split.len(), 2);
        assert_eq!(split[0]["id"], manual);
        assert_eq!((split[0]["mtu"].clone(), split[0]["mesh_managed"].clone()), (json!(1500), json!(false)));
        assert_eq!((split[1]["mtu"].clone(), split[1]["manual_auto"].clone()), (json!(1600), json!(false)));
        admin(&mut conn, "restore-mtu", json!({"action":"update_mesh","id":mesh,"openvpn_mtu":1500}));
        let joined = inventory(&mut conn).unwrap();
        assert_eq!(joined.len(), 1);
        assert_eq!(joined[0]["id"], manual);
        assert_eq!(joined[0]["mesh_managed"], true);
        let shared_snapshot = snapshot(&mut conn, 1).unwrap();
        assert_eq!(admin(&mut conn, "detach", json!({"action":"delete_openvpn_tunnel","id":manual}))["affected_nodes"], json!([]));
        assert_eq!(inventory(&mut conn).unwrap()[0]["manual_auto"], false);
        assert_eq!(snapshot(&mut conn, 1).unwrap(), shared_snapshot);
        assert!(apply(&mut conn, &command("mesh-only", json!({"action":"delete_openvpn_tunnel","id":manual}))).unwrap().is_err());
        admin(&mut conn, "attach-again", create(2, 1, 1500));
        admin(&mut conn, "disable", json!({"action":"update_mesh","id":mesh,"auto_openvpn":false}));
        let retained = inventory(&mut conn).unwrap();
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0]["id"], manual);
        assert_eq!(retained[0]["mesh_managed"], false);
        assert_eq!(retained[0]["manual_auto"], true);
        assert_eq!(snapshot(&mut conn, 1).unwrap(), shared_snapshot);
        admin(&mut conn, "remove-node", json!({"action":"delete_node","id":2}));
        assert!(inventory(&mut conn).unwrap().is_empty());
    }

    #[test]
    fn manual_auto_openvpn_duplicate_uses_independent_listener_and_family() {
        let (mut conn, _) = setup();
        let mut listener = report(1, Some("192.0.2.1"), vec![52000, 52001]);
        listener.features.openvpn_reachability.as_mut().unwrap().ipv6 = Some(OpenvpnReachableAddress {
            ip: "2001:db8::1".parse().unwrap(), configured: true,
        });
        listener.openvpn_listener_ports.as_mut().unwrap().ipv6 = vec![52000, 52002];
        db::save_client_report(&mut conn, 1, &listener).unwrap();
        db::save_client_report(&mut conn, 2, &report(2, None, vec![])).unwrap();
        // A forced first request is not adopted by the later shareable request.
        let mut separate = create(1, 2, 1500);
        separate["force_duplicate"] = true.into();
        assert_eq!(admin(&mut conn, "force", separate)["affected_nodes"], json!([1, 2]));
        assert_eq!(admin(&mut conn, "share", create(2, 1, 1500))["affected_nodes"], json!([1, 2]));
        let mut ipv6 = create(2, 1, 1500);
        ipv6["ipv6"] = true.into();
        assert_eq!(admin(&mut conn, "ipv6", ipv6)["affected_nodes"], json!([1, 2]));
        let links = inventory(&mut conn).unwrap();
        assert_eq!(links.iter().map(|r| r["endpoint"].as_str().unwrap()).collect::<Vec<_>>(),
            ["192.0.2.1:52000", "192.0.2.1:52001", "[2001:db8::1]:52002"]);
        assert_eq!(links.iter().map(|r| r["listener_address"].as_str().unwrap()).collect::<std::collections::HashSet<_>>().len(), 3);
        assert_eq!(admin(&mut conn, "share-repeat", create(1, 2, 1500))["affected_nodes"], json!([]));
        assert_eq!(inventory(&mut conn).unwrap(), links);
        admin(&mut conn, "delete-force", json!({"action":"delete_openvpn_tunnel","id":links[0]["id"]}));
        assert_eq!(inventory(&mut conn).unwrap(), links[1..]);
    }
}
