mod enrollment_link;

use std::{collections::BTreeMap, net::{IpAddr, SocketAddr}, sync::Arc, time::{Duration, Instant}};

use crate::schema::{
    application_kv,
    invites, mesh_group_memberships, mesh_groups, node_control_identities, nodes,
    tunnel_intents, wireguard_tunnels,
};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use axum::{
    Json, Router,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use diesel::{
    dsl::exists,
    prelude::*,
    sql_types::{Integer, Nullable, Text},
};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};

type Error = Box<dyn std::error::Error + Send + Sync>;
const COOKIE: &str = "__Host-cat4igp";
const LIFE: u64 = 900;

#[derive(Clone, Serialize, Deserialize)]
pub(crate) enum Operation {
    Account,
    SessionRevoked(String),
    RevokeSession(String),
    Inventory,
    Status,
    Mutate(Mutation),
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Mutation {
    pub request_id: String,
    pub action: Action,
    pub applied_at: chrono::NaiveDateTime,
}

impl std::fmt::Debug for Mutation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AdministratorMutation([redacted])")
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Action {
    Bootstrap {
        username: String,
        password_hash: String,
    },
    RenameNode {
        id: i32,
        name: String,
    },
    RenameMesh {
        id: i32,
        name: String,
    },
    InvalidateInvite {
        id: i32,
    },
    CreateWireguardTunnel {
        node_id_peer1: i32, node_id_peer2: i32, mtu: i32, ipv6: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        force_duplicate: bool,
    },
    CreateMesh {
        name: String,
        auto_wireguard: bool,
        mtu: i32,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        fec: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        faketcp: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wireguard_family: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        auto_l2tp_v2: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        auto_l2tp_v3: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auto_l2tp_v2_mtu: Option<i32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auto_l2tp_v3_mtu: Option<i32>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        dedicated_wireguard: bool,
        #[serde(default, skip_serializing_if = "cat4igp_shared::rest::operator::MeshTopology::is_full")]
        topology: cat4igp_shared::rest::operator::MeshTopology,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        auto_openvpn: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        openvpn_family: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        openvpn_mtu: Option<u16>,
    },
    UpdateMesh {
        id: i32,
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        mtu: Option<i32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        dedicated_wireguard: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        fec: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        faketcp: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        auto_openvpn: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        openvpn_family: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        openvpn_mtu: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        auto_wireguard: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        wireguard_family: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        auto_l2tp_v2: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        auto_l2tp_v3: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        auto_l2tp_v2_mtu: Option<i32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        auto_l2tp_v3_mtu: Option<i32>,
    },
    SetMeshFec {
        id: i32,
        fec: bool,
    },
    SetMeshFaketcp {
        id: i32,
        faketcp: bool,
    },
    SetMeshMtu {
        id: i32,
        mtu: i32,
    },
    SetMeshWireguardSharing {
        id: i32,
        dedicated_wireguard: bool,
    },
    AddMembership {
        mesh_id: i32,
        node_id: i32,
        #[serde(skip_serializing_if = "Option::is_none")]
        group: Option<cat4igp_shared::rest::operator::MeshGroup>,
    },
    RemoveMembership {
        mesh_id: i32,
        node_id: i32,
    },
    DeleteMesh {
        id: i32,
    },
    DeleteNode {
        id: i32,
    },
    RemoveTunnelIntent {
        tunnel_id: i32,
        kind: IntentKind,
    },
    DeleteWireguardTunnel { tunnel_id: i32 },
    SetTunnelRefreshMode { tunnel_id: i32, mode: cat4igp_shared::control::RefreshMode },
    CreateL2tpTunnel {
        node_id_peer1: i32, node_id_peer2: i32,
        endpoint_peer1: String, endpoint_peer2: String,
        udp_port_peer1: u16, udp_port_peer2: u16,
        session_id_peer1: u32, session_id_peer2: u32,
        cookie_peer1: String, cookie_peer2: String,
        security_mode: String, wireguard_tunnel_id: Option<i32>, mtu: i32,
    },
    DeleteL2tpTunnel { id: i32 },
    CreateL2tpV2Tunnel {
        node_id_peer1: i32, node_id_peer2: i32,
        endpoint_peer1: String, endpoint_peer2: String,
        udp_port_peer1: u16, udp_port_peer2: u16,
        address_peer1: String, address_peer2: String,
        secret: String, mtu: i32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wireguard_tunnel_id: Option<i32>,
    },
    DeleteL2tpV2Tunnel { id: i32 },
    CreateAutoOpenvpnTunnel {
        node_id_peer1: i32, node_id_peer2: i32, ipv6: bool, mtu: u16,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        force_duplicate: bool,
    },
    CreateOpenvpnTunnel { listener_node_id: i32, dialer_node_id: i32, link: crate::openvpn::Link<Option<cat4igp_shared::control::OpenvpnFingerprint>> },
    DeleteOpenvpnTunnel { id: i32 },
    UpdateOpenvpnPins { id: i32, fingerprints: crate::openvpn::PinPair },
}


#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum IntentKind {
    Manual,
    Legacy,
}

// Preserve SQLite timestamp text verbatim instead of reformatting it through Chrono.
#[derive(diesel::deserialize::FromSqlRow, Serialize)]
#[serde(transparent)]
struct TimestampText(String);

impl diesel::deserialize::FromSql<diesel::sql_types::Timestamp, diesel::sqlite::Sqlite>
    for TimestampText
{
    fn from_sql(
        value: diesel::sqlite::SqliteValue<'_, '_, '_>,
    ) -> diesel::deserialize::Result<Self> {
        <String as diesel::deserialize::FromSql<Text, diesel::sqlite::Sqlite>>::from_sql(value)
            .map(Self)
    }
}

// SQLite JSON extraction is not exposed by Diesel's built-in SQLite functions.
mod json_functions {
    use super::*;
    diesel::define_sql_function! {
        #[sql_name = "json_extract"]
        fn text(value: Text, path: Text) -> Nullable<Text>;
    }
    diesel::define_sql_function! {
        #[sql_name = "json_extract"]
        fn integer(value: Text, path: Text) -> Nullable<Integer>;
    }
}

fn invalidate_invites(
    conn: &mut diesel::SqliteConnection,
    predicate: impl BoxableExpression<
        invites::table,
        diesel::sqlite::Sqlite,
        SqlType = Nullable<diesel::sql_types::Bool>,
    > + Clone
    + 'static,
    reason: &str,
) -> Result<(), Error> {
    let selection: Box<
        dyn BoxableExpression<
                invites::table,
                diesel::sqlite::Sqlite,
                SqlType = Nullable<diesel::sql_types::Bool>,
            >,
    > = Box::new(predicate.clone());
    let deletion: Box<
        dyn BoxableExpression<
                invites::table,
                diesel::sqlite::Sqlite,
                SqlType = Nullable<diesel::sql_types::Bool>,
            >,
    > = Box::new(predicate);
    let codes = invites::table
        .select(invites::code.nullable())
        .into_boxed()
        .filter(selection).load::<Option<String>>(conn)?;
    let result = serde_json::to_string(&Result::<String, String>::Err(reason.into()))?;
    for code in codes.into_iter().flatten() {
        diesel::sql_query("UPDATE application_kv SET value=json_set(value,'$.result',?) WHERE substr(key,1,23)='operator_invite_result/' AND json_extract(json_extract(value,'$.result'),'$.Ok')=?")
            .bind::<Text, _>(&result).bind::<Text, _>(code).execute(conn)?;
    }
    diesel::delete(invites::table.filter(deletion)).execute(conn)?;
    Ok(())
}

fn tunnel_ports_in_use(conn: &mut diesel::SqliteConnection, peers: [(i32, u16); 2]) -> Result<bool, Error> {
    let used = |node1: i32, port1: i32, node2: i32, port2: i32| {
        peers.iter().any(|&(node, port)| (node == node1 && i32::from(port) == port1) || (node == node2 && i32::from(port) == port2))
    };
    Ok(crate::db::all_l2tp_rows(conn)?.iter().any(|r| used(r.node_id_peer1, r.udp_port_peer1, r.node_id_peer2, r.udp_port_peer2))
        || crate::db::l2tp_v2_rows(conn)?.iter().any(|r| used(r.node_id_peer1, r.udp_port_peer1, r.node_id_peer2, r.udp_port_peer2)))
}


fn valid_name(name: &str) -> bool {
    !name.trim().is_empty() && name.len() <= 256 && !name.chars().any(char::is_control)
}

fn mesh_uses_proxy(conn: &mut diesel::SqliteConnection, mesh: i32, mtu: Option<i32>, families: &[bool]) -> Result<bool, Error> {
    use diesel::prelude::*;
    let mut links = wireguard_tunnels::table.inner_join(tunnel_intents::table.on(tunnel_intents::tunnel_id.eq(wireguard_tunnels::id)))
        .filter(tunnel_intents::kind.eq("mesh")).filter(tunnel_intents::mesh_id.eq(mesh)).select(wireguard_tunnels::id).into_boxed();
    if let Some(mtu) = mtu { links = links.filter(wireguard_tunnels::mtu.eq(mtu)); }
    links = links.filter(wireguard_tunnels::endpoint_ipv6.eq_any(families.iter().copied()));
    for id in links.load::<i32>(conn)? {
        if crate::refresh::load(conn, id)?.mode == cat4igp_shared::control::RefreshMode::Proxy {
            return Ok(true);
        }
    }
    Ok(false)
}

fn apply_l2tp_addresses(conn: &mut diesel::SqliteConnection, command: &Mutation) -> Result<Result<Option<String>, String>, Error> {
    use diesel::prelude::*;
    use crate::schema::wireguard_tunnels as w;
    let (peers, underlay, auto_outer, auto_ppp) = match &command.action {
        Action::CreateL2tpTunnel { node_id_peer1, node_id_peer2, wireguard_tunnel_id, endpoint_peer1, endpoint_peer2, .. } =>
            ((*node_id_peer1, *node_id_peer2), *wireguard_tunnel_id, endpoint_peer1.is_empty() && endpoint_peer2.is_empty(), false),
        Action::CreateL2tpV2Tunnel { node_id_peer1, node_id_peer2, wireguard_tunnel_id, endpoint_peer1, endpoint_peer2, address_peer1, address_peer2, .. } =>
            ((*node_id_peer1, *node_id_peer2), *wireguard_tunnel_id, endpoint_peer1.is_empty() && endpoint_peer2.is_empty(), address_peer1.is_empty() && address_peer2.is_empty()),
        _ => return topology_mutation(conn, command),
    };
    let automatic_underlay = underlay.filter(|_| auto_outer);
    if automatic_underlay.is_none() && !auto_ppp { return topology_mutation(conn, command); }
    let mut rejection = None;
    let result = conn.transaction::<_, Error, _>(|conn| {
        let mut command = command.clone();
        if let Some(id) = automatic_underlay {
            if !crate::tunnel::supports_underlay(conn, id, peers, "wireguard")? {
                return Ok(Err("WireGuard tunnel must connect the same nodes".into()));
            }
            let mut pair = crate::wireguard_ipv4::ensure(conn, id)?;
            if w::table.find(id).select(w::node_id_peer1).first::<i32>(conn)? != peers.0 { pair.reverse(); }
            match &mut command.action {
                Action::CreateL2tpTunnel { endpoint_peer1, endpoint_peer2, .. } |
                Action::CreateL2tpV2Tunnel { endpoint_peer1, endpoint_peer2, .. } => {
                    [*endpoint_peer1, *endpoint_peer2] = pair.map(|ip| ip.to_string());
                }
                _ => unreachable!(),
            }
        }
        if auto_ppp && let Action::CreateL2tpV2Tunnel { address_peer1, address_peer2, .. } = &mut command.action {
            let Some(pair) = crate::wireguard_ipv4::LinkPool::load(conn)?.take(0) else {
                rejection = Some("Tunnel IPv4 address pool exhausted".into());
                return Err(diesel::result::Error::RollbackTransaction.into());
            };
            [*address_peer1, *address_peer2] = pair.map(|ip| ip.to_string());
        }
        match topology_mutation(conn, &command)? {
            Ok(value) => Ok(Ok(value)),
            Err(error) => {
                rejection = Some(error);
                Err(diesel::result::Error::RollbackTransaction.into())
            }
        }
    });
    if let Err(error) = &result && matches!(error.downcast_ref(), Some(diesel::result::Error::RollbackTransaction))
        && let Some(error) = rejection { return Ok(Err(error)); }
    result
}

fn topology_mutation(
    conn: &mut diesel::SqliteConnection,
    command: &Mutation,
) -> Result<Result<Option<String>, String>, Error> {
    use diesel::prelude::*;
    let started = std::time::Instant::now();
    let mesh_edit = match &command.action {
        Action::UpdateMesh { id, .. } | Action::SetMeshMtu { id, .. } => Some(*id),
        _ => None,
    };
    let (mut wireguard_time, mut l2tp_time) = (std::time::Duration::ZERO, std::time::Duration::ZERO);
    let mut wireguard_profile = None;
    let openvpn_link = match &command.action {
        Action::CreateOpenvpnTunnel { listener_node_id, dialer_node_id, link } => Some(link.resolve(conn, *listener_node_id, *dialer_node_id)?),
        Action::UpdateOpenvpnPins { id, fingerprints } => Some(crate::openvpn::confirmed_pin_update(conn, *id, *fingerprints)?),
        _ => None,
    };
    let openvpn_link = match openvpn_link.transpose() {
        Ok(link) => link,
        Err(error) => return Ok(Err(error.into())),
    };
    let missing = match &command.action {
        Action::AddMembership { mesh_id, node_id, .. }
        | Action::RemoveMembership { mesh_id, node_id } => (!(*mesh_id > 0
            && diesel::select(exists(mesh_groups::table.find(mesh_id)))
                .get_result::<bool>(conn)?)
            || !(*node_id > 0
                && diesel::select(exists(nodes::table.find(node_id))).get_result::<bool>(conn)?))
        .then_some("node or mesh not found"),
        Action::DeleteMesh { id } | Action::UpdateMesh { id, .. } | Action::SetMeshFec { id, .. } | Action::SetMeshFaketcp { id, .. }
        | Action::SetMeshMtu { id, .. } | Action::SetMeshWireguardSharing { id, .. } => (!(*id > 0
            && diesel::select(exists(mesh_groups::table.find(id))).get_result::<bool>(conn)?))
        .then_some("mesh not found"),
        Action::DeleteNode { id } => (!(*id > 0
            && diesel::select(exists(nodes::table.find(id))).get_result::<bool>(conn)?))
        .then_some("node not found"),
        Action::DeleteWireguardTunnel { tunnel_id } | Action::RemoveTunnelIntent { tunnel_id, .. } | Action::SetTunnelRefreshMode { tunnel_id, .. } => (!(*tunnel_id > 0
            && diesel::select(exists(wireguard_tunnels::table.find(tunnel_id)))
                .get_result::<bool>(conn)?))
        .then_some("tunnel not found"),
        Action::CreateWireguardTunnel { node_id_peer1, node_id_peer2, mtu, .. } => {
            if !(1280..=9000).contains(mtu) { return Ok(Err("invalid WireGuard MTU".into())); }
            (node_id_peer1 == node_id_peer2 || *node_id_peer1 <= 0 || *node_id_peer2 <= 0
                || !diesel::select(exists(nodes::table.find(node_id_peer1))).get_result::<bool>(conn)?
                || !diesel::select(exists(nodes::table.find(node_id_peer2))).get_result::<bool>(conn)?)
                .then_some("node not found or identical")
        }
        Action::CreateAutoOpenvpnTunnel { node_id_peer1, node_id_peer2, mtu, .. } => {
            if !cat4igp_shared::control::OPENVPN_MTU_RANGE.contains(mtu) { return Ok(Err("invalid OpenVPN MTU".into())); }
            (node_id_peer1 == node_id_peer2 || *node_id_peer1 <= 0 || *node_id_peer2 <= 0
                || !diesel::select(exists(nodes::table.find(node_id_peer1))).get_result::<bool>(conn)?
                || !diesel::select(exists(nodes::table.find(node_id_peer2))).get_result::<bool>(conn)?)
                .then_some("node not found or identical")
        }
        Action::CreateL2tpTunnel { node_id_peer1, node_id_peer2, .. } | Action::CreateL2tpV2Tunnel { node_id_peer1, node_id_peer2, .. } => (node_id_peer1 == node_id_peer2 || *node_id_peer1 <= 0 || *node_id_peer2 <= 0 || !diesel::select(exists(nodes::table.find(node_id_peer1))).get_result::<bool>(conn)? || !diesel::select(exists(nodes::table.find(node_id_peer2))).get_result::<bool>(conn)?).then_some("node not found or identical"),
        Action::DeleteL2tpTunnel { id } => (!crate::db::l2tp_rows(conn)?.iter().any(|row| row.id == *id)).then_some("L2TP tunnel not found"),
        Action::DeleteL2tpV2Tunnel { id } => (!crate::db::l2tp_v2_rows(conn)?.iter().any(|row| row.id == *id)).then_some("L2TPv2 tunnel not found"),
        Action::CreateOpenvpnTunnel { .. } | Action::UpdateOpenvpnPins { .. } => None,
        Action::DeleteOpenvpnTunnel { id } => (!crate::openvpn::exists(conn, *id)?).then_some("OpenVPN tunnel not found"),
        _ => return Err("not a topology mutation".into()),
    };
    if let Some(message) = missing { return Ok(Err(message.into())); }
    if let Action::DeleteOpenvpnTunnel { id } = &command.action
        && crate::mesh_openvpn::mesh_only(conn, *id)? {
        return Ok(Err("remove the mesh membership or disable Auto OpenVPN to remove this tunnel".into()));
    }
    if let Action::AddMembership { mesh_id, node_id, group } = &command.action {
        let topology = mesh_groups::table.find(mesh_id).select(mesh_groups::topology).first::<String>(conn)?;
        let requested = group.map(|group| group.as_str());
        if !crate::db::valid_mesh_group(&topology, requested) {
            return Ok(Err(crate::db::mesh_group_error(&topology).into()));
        }
        let current = mesh_group_memberships::table.filter(mesh_group_memberships::mesh_group_id.eq(mesh_id))
            .filter(mesh_group_memberships::node_id.eq(node_id)).select(mesh_group_memberships::mesh_group)
            .first::<Option<String>>(conn).optional()?;
        if current.is_some_and(|current| current.as_deref() != requested) {
            return Ok(Err("remove the existing membership before changing A/B group".into()));
        }
    }
    if let Action::DeleteWireguardTunnel { tunnel_id } = &command.action {
        if diesel::select(exists(tunnel_intents::table.filter(tunnel_intents::tunnel_id.eq(tunnel_id))
            .filter(tunnel_intents::kind.eq("mesh")))).get_result::<bool>(conn)? {
            return Ok(Err("WireGuard tunnel is owned by a mesh".into()));
        }
    }
    if let Action::DeleteL2tpTunnel { id } | Action::DeleteL2tpV2Tunnel { id } = &command.action {
        if crate::mesh_l2tp::is_managed(conn, *id)? {
            return Ok(Err("L2TP tunnel is owned by an automatic mesh policy".into()));
        }
    }
    if let Action::SetTunnelRefreshMode { tunnel_id, mode } = &command.action {
        let state = crate::refresh::load(conn, *tunnel_id)?;
        if *mode == cat4igp_shared::control::RefreshMode::Proxy {
            let (node, _) = crate::db::tunnel_peer_node_ids(conn, *tunnel_id)?;
            if crate::db::topology_snapshot(conn, node, 0)?.tunnels.iter().any(|t| t.tunnel_id == *tunnel_id && t.faketcp) {
                return Ok(Err("userspace UDP proxy cannot refresh FakeTCP transport".into()));
            }
        }
        if !crate::refresh::mode_change_allowed(&state, *mode) { return Ok(Err("cannot change mode during a dual-link transition".into())); }
        if *mode != cat4igp_shared::control::RefreshMode::Current {
            let (a, b) = crate::db::tunnel_peer_node_ids(conn, *tunnel_id)?;
            for node in [a, b] {
                let supported = crate::db::feature_support(conn, node)?.is_some_and(|f| match mode {
                    cat4igp_shared::control::RefreshMode::Proxy => f.refresh_proxy,
                    cat4igp_shared::control::RefreshMode::DualLink => f.refresh_dual_link,
                    _ => true,
                });
                if !supported { return Ok(Err(format!("node {node} lacks refresh capability"))); }
            }
        }
    }
    let l2tp_requirements = match &command.action {
        Action::CreateL2tpTunnel { node_id_peer1, node_id_peer2, wireguard_tunnel_id, .. } => Some((*node_id_peer1, *node_id_peer2, false, wireguard_tunnel_id.is_some())),
        Action::CreateL2tpV2Tunnel { node_id_peer1, node_id_peer2, wireguard_tunnel_id, .. } => Some((*node_id_peer1, *node_id_peer2, true, wireguard_tunnel_id.is_some())),
        _ => None,
    };
    if let Some((first, second, v2, wireguard)) = l2tp_requirements {
        for node in [first, second] {
            let features = crate::db::feature_support(conn, node)?;
            if !features.is_some_and(|f| (if v2 { f.l2tp_v2 } else { f.l2tp_v3 }) && (!wireguard || f.wireguard)) {
                return Ok(Err(format!("node {node} has unknown or unsupported L2TP{} capability", if v2 { "v2" } else { "v3" })));
            }
        }
    }
    if let Action::CreateL2tpV2Tunnel { node_id_peer1, node_id_peer2, endpoint_peer1, endpoint_peer2, udp_port_peer1, udp_port_peer2, address_peer1, address_peer2, secret, mtu, wireguard_tunnel_id } = &command.action {
        let ipv4 = |s: &str| s.parse::<std::net::Ipv4Addr>().ok().filter(|v| !v.is_unspecified() && !v.is_multicast() && !v.is_broadcast() && !v.is_loopback() && v.octets()[0] != 0 && v.octets()[0] < 240);
        let (a, b) = (ipv4(endpoint_peer1), ipv4(endpoint_peer2));
        let (p, q) = (ipv4(address_peer1), ipv4(address_peer2));
        if a.is_none() || b.is_none() || a == b || p.is_none() || q.is_none() || p == q || *udp_port_peer1 == 0 || *udp_port_peer2 == 0 || !(1280..=if wireguard_tunnel_id.is_some() { 65000 } else { 1500 }).contains(mtu) || secret.is_empty() || secret.len() > 255 || !secret.bytes().all(|b| (b'!'..=b'~').contains(&b) && !matches!(b, b'"' | b'\\' | b'#')) {
            return Ok(Err("invalid L2TPv2 endpoints, PPP addresses, secret or MTU".into()));
        }
        let ppp = [p.unwrap(), q.unwrap()];
        if ppp.iter().any(|ip| ip.is_link_local()) && !crate::wireguard_ipv4::LinkPool::load(conn)?.is_free(ppp) {
            return Ok(Err("PPP address already used by another tunnel".into()));
        }
        if let Some(id) = wireguard_tunnel_id {
            if !crate::tunnel::supports_underlay(conn, *id, (*node_id_peer1, *node_id_peer2), "wireguard")? { return Ok(Err("WireGuard tunnel must connect the same nodes".into())); }
            let endpoints = [a.unwrap(), b.unwrap()];
            let managed = crate::mesh_l2tp::matches_managed_pair(conn, *id, *node_id_peer1, endpoints.map(Into::into))?;
            if !managed && (endpoints.iter().any(|ip| ip.is_link_local())
                || crate::db::l2tp_v2_rows(conn)?.iter().filter(|r| r.wireguard_tunnel_id.is_some()).any(|r| [&r.endpoint_peer1, &r.endpoint_peer2].iter().any(|s| s.parse::<std::net::Ipv4Addr>().ok().is_some_and(|ip| endpoints.contains(&ip))))
                || crate::db::all_l2tp_rows(conn)?.iter().filter(|r| r.wireguard_tunnel_id.is_some()).any(|r| [&r.endpoint_peer1, &r.endpoint_peer2].iter().any(|s| s.parse::<std::net::Ipv4Addr>().ok().is_some_and(|ip| endpoints.contains(&ip))))) {
                return Ok(Err("WireGuard L2TP address unavailable for this tunnel".into()));
            }
            let outer = wireguard_tunnels::table.select((wireguard_tunnels::endpoint_peer1, wireguard_tunnels::endpoint_peer2)).load::<(Option<String>, Option<String>)>(conn)?;
            if outer.iter().flat_map(|(x,y)| [x,y]).flatten().filter_map(|s| s.parse::<std::net::SocketAddr>().ok()).any(|s| matches!(s.ip(), std::net::IpAddr::V4(ip) if endpoints.contains(&ip))) {
                return Ok(Err("WireGuard L2TP address conflicts with an outer endpoint".into()));
            }
        }
        if wireguard_tunnel_id.is_none() && [a.unwrap(), b.unwrap()].iter().any(|ip| ip.is_link_local()) {
            return Ok(Err("link-local L2TPv2 endpoints require their managed WireGuard tunnel".into()));
        }
        if tunnel_ports_in_use(conn, [(*node_id_peer1, *udp_port_peer1), (*node_id_peer2, *udp_port_peer2)])? { return Ok(Err("L2TP UDP port already used on node".into())); }
    }
    if let Action::CreateL2tpTunnel { node_id_peer1, node_id_peer2, endpoint_peer1, endpoint_peer2, udp_port_peer1, udp_port_peer2, session_id_peer1, session_id_peer2, cookie_peer1, cookie_peer2, security_mode, wireguard_tunnel_id, mtu } = &command.action {
        let address = |s: &str| s.parse::<std::net::IpAddr>().ok().filter(|ip| match ip {
            std::net::IpAddr::V4(v) => !v.is_unspecified() && !v.is_multicast() && !v.is_broadcast() && !v.is_loopback(),
            std::net::IpAddr::V6(v) => !v.is_unspecified() && !v.is_multicast() && !v.is_loopback() && !v.is_unicast_link_local() && v.to_ipv4_mapped().is_none(),
        });
        let a = address(endpoint_peer1); let b = address(endpoint_peer2);
        let cookie = |s: &str| s.len() == 16 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if a.is_none() || b.is_none() || a == b || a.unwrap().is_ipv4() != b.unwrap().is_ipv4() || *udp_port_peer1 == 0 || *udp_port_peer2 == 0 || *session_id_peer1 == 0 || *session_id_peer2 == 0 || !cookie(cookie_peer1) || !cookie(cookie_peer2) || !(576..=65477).contains(mtu) {
            return Ok(Err("invalid L2TP endpoints, session, cookie or MTU".into()));
        }
        if tunnel_ports_in_use(conn, [(*node_id_peer1, *udp_port_peer1), (*node_id_peer2, *udp_port_peer2)])? { return Ok(Err("L2TP UDP port already used on node".into())); }
        match (security_mode.as_str(), wireguard_tunnel_id) {
            ("pure", None) => {},
            ("wireguard", Some(id)) => {
                if !crate::tunnel::supports_underlay(conn, *id, (*node_id_peer1, *node_id_peer2), "wireguard")? { return Ok(Err("WireGuard tunnel must connect the same nodes".into())); }
                let managed = crate::mesh_l2tp::matches_managed_pair(conn, *id, *node_id_peer1, [a.unwrap(), b.unwrap()])?;
                if !managed {
                    if [a.unwrap(), b.unwrap()].iter().any(|ip| matches!(ip, std::net::IpAddr::V4(v) if v.is_link_local())) {
                        return Ok(Err("link-local L2TPv3 endpoints require their managed WireGuard tunnel".into()));
                    }
                    if crate::db::l2tp_v2_rows(conn)?.iter().filter(|r| r.wireguard_tunnel_id.is_some()).any(|r| [&r.endpoint_peer1, &r.endpoint_peer2].iter().any(|s| s.parse::<std::net::IpAddr>().ok().is_some_and(|ip| Some(ip) == a || Some(ip) == b))) {
                        return Ok(Err("WireGuard L2TP address already in use".into()));
                    }
                    for row in crate::db::all_l2tp_rows(conn)?.iter().filter(|row| row.security_mode == "wireguard") {
                        for (ip, node) in [(a, *node_id_peer1), (b, *node_id_peer2)] {
                            for (other, owner) in [(&row.endpoint_peer1, row.node_id_peer1), (&row.endpoint_peer2, row.node_id_peer2)] {
                                if other.parse::<std::net::IpAddr>().ok() == ip && (owner != node || row.wireguard_tunnel_id != Some(*id)) {
                                    return Ok(Err("WireGuard L2TP address belongs to another node or tunnel".into()));
                                }
                            }
                        }
                    }
                }
            },
            _ => return Ok(Err("invalid L2TP security mode".into())),
        }
    }
    if let Action::SetMeshFec { id, fec: true } = &command.action {
        if !mesh_groups::table.find(id).select(mesh_groups::auto_wireguard).first::<bool>(conn)? {
            return Ok(Err("FEC requires Auto WireGuard".into()));
        }
    }
    if let Action::SetMeshFaketcp { id, faketcp: true } = &command.action {
        if !mesh_groups::table.find(id).select(mesh_groups::auto_wireguard).first::<bool>(conn)? {
            return Ok(Err("FakeTCP requires Auto WireGuard".into()));
        }
    }
    if let Action::SetMeshFaketcp { id, faketcp: true } = &command.action {
        if mesh_uses_proxy(conn, *id, None, &[false, true])? {
            return Ok(Err("userspace UDP proxy cannot refresh FakeTCP transport".into()));
        }
    }
    if let Action::SetMeshMtu { id, mtu } = &command.action {
        if !(1280..=9000).contains(mtu) {
            return Ok(Err("MTU must be between 1280 and 9000".into()));
        }
        if !mesh_groups::table.find(id).select(mesh_groups::auto_wireguard).first::<bool>(conn)? {
            return Ok(Err("MTU requires Auto WireGuard".into()));
        }
    }
    if let Action::SetMeshWireguardSharing { id, .. } = &command.action {
        if !mesh_groups::table.find(id).select(mesh_groups::auto_wireguard).first::<bool>(conn)? {
            return Ok(Err("WireGuard sharing requires Auto WireGuard".into()));
        }
    }
    let openvpn_policy = if let Action::UpdateMesh { id, auto_openvpn, openvpn_family, openvpn_mtu, .. } = &command.action
        && (auto_openvpn.is_some() || openvpn_family.is_some() || openvpn_mtu.is_some()) {
        let current = crate::mesh_openvpn::policy(conn, *id)?;
        let enabled = auto_openvpn.unwrap_or(current.is_some());
        if let Some(family) = openvpn_family && (!enabled || !crate::mesh_openvpn::valid_family(family)) {
            return Ok(Err("OpenVPN endpoint family requires Auto OpenVPN and must be ipv4, ipv6, or both".into()));
        }
        if openvpn_mtu.is_some_and(|mtu| !enabled || !cat4igp_shared::control::OPENVPN_MTU_RANGE.contains(&mtu)) {
            return Ok(Err("OpenVPN MTU requires Auto OpenVPN and must be between 1280 and 9000".into()));
        }
        Some(enabled.then(|| {
            let (family, mtu) = current.unwrap_or_else(|| ("both".into(), cat4igp_shared::control::OPENVPN_DEFAULT_MTU));
            (openvpn_family.clone().unwrap_or(family), openvpn_mtu.unwrap_or(mtu))
        }))
    } else { None };
    let edit = if let Action::UpdateMesh { id, name, mtu, dedicated_wireguard, fec, faketcp,
        auto_wireguard, wireguard_family, auto_l2tp_v2, auto_l2tp_v3, auto_l2tp_v2_mtu, auto_l2tp_v3_mtu, .. } = &command.action {
        if name.as_deref().is_some_and(|name| !valid_name(name)) {
            return Ok(Err("invalid mesh name".into()));
        }
        let mut mesh = mesh_groups::table.find(id).first::<crate::models::MeshGroup>(conn)?;
        let previous = mesh.endpoint_families();
        let was_enabled = mesh.auto_wireguard;
        let had_faketcp = mesh.auto_wireguard_faketcp;
        mesh.auto_wireguard = auto_wireguard.unwrap_or(was_enabled);
        if !mesh.auto_wireguard && (mtu.is_some() || dedicated_wireguard.is_some() || fec.is_some() || faketcp.is_some()
            || wireguard_family.is_some() || *auto_l2tp_v2 == Some(true) || *auto_l2tp_v3 == Some(true)
            || auto_l2tp_v2_mtu.is_some() || auto_l2tp_v3_mtu.is_some()) {
            return Ok(Err("WireGuard and automatic L2TP settings require Auto WireGuard".into()));
        }
        if let Some(family) = wireguard_family {
            if !matches!(family.as_str(), "ipv4" | "ipv6" | "both") { return Ok(Err("invalid WireGuard endpoint family".into())); }
            mesh.wireguard_family.clone_from(family);
        }
        let mtu_changed = mtu.is_some_and(|mtu| mtu != mesh.auto_wireguard_mtu);
        if mtu.is_some_and(|mtu| !(1280..=9000).contains(&mtu)) {
            return Ok(Err("MTU must be between 1280 and 9000".into()));
        }
        let share = crate::db::mesh_tunnel_sharing(conn, *id)?;
        let target_share = if mesh.auto_wireguard { dedicated_wireguard.map_or(share, |dedicated| !dedicated) } else { true };
        let sharing = (target_share != share).then_some(target_share);
        mesh.auto_wireguard_mtu = if mesh.auto_wireguard { mtu.unwrap_or(if was_enabled { mesh.auto_wireguard_mtu } else { 1420 }) } else { 0 };
        mesh.auto_wireguard_fec = mesh.auto_wireguard && fec.unwrap_or(mesh.auto_wireguard_fec);
        mesh.auto_wireguard_faketcp = mesh.auto_wireguard && faketcp.unwrap_or(had_faketcp);
        if !mesh.auto_wireguard { mesh.wireguard_family = "both".into(); }
        let families = mesh.endpoint_families();
        if mesh.auto_wireguard_faketcp && !had_faketcp && sharing.is_none()
            && mesh_uses_proxy(conn, *id, mtu_changed.then_some(mesh.auto_wireguard_mtu), families)? {
            return Ok(Err("userspace UDP proxy cannot refresh FakeTCP transport".into()));
        }
        let l2tp = if !mesh.auto_wireguard && was_enabled {
            Some([None; 2])
        } else if auto_l2tp_v2.is_some() || auto_l2tp_v3.is_some() || auto_l2tp_v2_mtu.is_some() || auto_l2tp_v3_mtu.is_some() {
            let mut policy = crate::mesh_l2tp::policy(conn, *id)?;
            for (index, (enabled, mtu, min, max)) in [(*auto_l2tp_v2, *auto_l2tp_v2_mtu, 1280, 65000), (*auto_l2tp_v3, *auto_l2tp_v3_mtu, 576, 65477)].into_iter().enumerate() {
                let active = enabled.unwrap_or(policy[index].is_some());
                if mtu.is_some_and(|mtu| !active || !(min..=max).contains(&mtu)) {
                    return Ok(Err(format!("invalid Auto L2TPv{} MTU", index + 2)));
                }
                if enabled.is_some() || mtu.is_some() { policy[index] = active.then_some(mtu); }
            }
            Some(policy)
        } else { None };
        if let Some(name) = name { mesh.name.clone_from(name); }
        let move_links = previous != families || mtu_changed || sharing.is_some();
        Some((mesh, sharing, previous, move_links, l2tp))
    } else { None };
    let ownership_check = || diesel::dsl::sql::<diesel::sql_types::Bool>(
        "NOT EXISTS (SELECT 1 FROM application_kv \
         WHERE key >= 'tunnel_intent/' || wireguard_tunnels.id || '/' \
           AND key < 'tunnel_intent/' || wireguard_tunnels.id || '0')",
    ); // '/' and its immediate successor '0' bound the canonical key prefix.
    let ownership_start = std::time::Instant::now();
    // ponytail: untracked legacy writers retain ambiguous ownership; upgrade all writers before removing this guard.
    diesel::insert_into(tunnel_intents::table)
        .values(
            wireguard_tunnels::table
                .filter(ownership_check())
                .select((
                    wireguard_tunnels::id,
                    "legacy".into_sql::<Text>(),
                    0.into_sql::<Integer>(),
                )),
        )
        .into_columns((
            tunnel_intents::tunnel_id,
            tunnel_intents::kind,
            tunnel_intents::mesh_id,
        ))
        .execute(conn)?;
    let ownership_time = ownership_start.elapsed();
    let before_start = std::time::Instant::now();
    // Capture recipients before deleting edges; also include all current identities for additions.
    let recipients = crate::schema::node_control_identities::table
        .select(crate::schema::node_control_identities::node_id)
        .order(crate::schema::node_control_identities::node_id)
        .load::<i32>(conn)?;
    let before = recipients.into_iter().map(|id| {
        crate::db::topology_snapshot(conn, id, 0).map(|snapshot| (id, snapshot))
    }).collect::<Result<Vec<_>, _>>()?;
    let before_time = before_start.elapsed();
    match &command.action {
        Action::CreateWireguardTunnel { node_id_peer1, node_id_peer2, mtu, ipv6, force_duplicate } => {
            crate::db::create_manual_wireguard_at(conn, *node_id_peer1, *node_id_peer2, *mtu, *ipv6, *force_duplicate, command.applied_at)?;
        }
        Action::SetTunnelRefreshMode { tunnel_id, mode } => {
            if let Err(error) = crate::refresh::set_mode(conn, *tunnel_id, *mode)? { return Ok(Err(error)); }
        }
        Action::CreateAutoOpenvpnTunnel { node_id_peer1, node_id_peer2, ipv6, mtu, force_duplicate } => {
            crate::mesh_openvpn::request_manual(conn, [*node_id_peer1, *node_id_peer2], *ipv6, *mtu, *force_duplicate)?;
            crate::mesh_openvpn::reconcile(conn, Some(*node_id_peer1), command.applied_at)?;
        }
        Action::CreateOpenvpnTunnel { listener_node_id, dialer_node_id, .. } => {
            crate::openvpn::insert(conn, *listener_node_id, *dialer_node_id, openvpn_link.as_ref().expect("validated OpenVPN link"))?;
        }
        Action::UpdateOpenvpnPins { id, .. } => {
            crate::openvpn::save_pin_update(conn, *id, openvpn_link.as_ref().expect("validated OpenVPN pin update"))?;
        }
        Action::DeleteOpenvpnTunnel { id } => {
            crate::mesh_openvpn::delete_manual(conn, *id)?;
            crate::mesh_openvpn::reconcile(conn, None, command.applied_at)?;
        }
        Action::CreateL2tpV2Tunnel { node_id_peer1, node_id_peer2, endpoint_peer1, endpoint_peer2, udp_port_peer1, udp_port_peer2, address_peer1, address_peer2, secret, mtu, wireguard_tunnel_id } => {
            let id = crate::db::next_management_id(conn, "tunnel")?;
            diesel::sql_query("INSERT INTO l2tpv2_tunnels VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")
                .bind::<Integer,_>(id).bind::<Integer,_>(node_id_peer1).bind::<Integer,_>(node_id_peer2)
                .bind::<Text,_>(endpoint_peer1).bind::<Text,_>(endpoint_peer2)
                .bind::<Integer,_>(i32::from(*udp_port_peer1)).bind::<Integer,_>(i32::from(*udp_port_peer2))
                .bind::<Text,_>(address_peer1).bind::<Text,_>(address_peer2).bind::<Text,_>(secret).bind::<Integer,_>(mtu).bind::<Nullable<Integer>,_>(wireguard_tunnel_id).execute(conn)?;
        }
        Action::DeleteL2tpV2Tunnel { id } => {
            diesel::sql_query("DELETE FROM l2tpv2_tunnels WHERE id=?").bind::<Integer,_>(id).execute(conn)?;
        }
        Action::CreateL2tpTunnel { node_id_peer1, node_id_peer2, endpoint_peer1, endpoint_peer2, udp_port_peer1, udp_port_peer2, session_id_peer1, session_id_peer2, cookie_peer1, cookie_peer2, security_mode, wireguard_tunnel_id, mtu } => {
            let id = crate::db::next_management_id(conn, "tunnel")?;
            diesel::sql_query("INSERT INTO l2tpv3_tunnels VALUES (?,'static',?,?,?,?,?,?,?,?,?,?,?,?,?)")
                .bind::<Integer,_>(id).bind::<Integer,_>(node_id_peer1).bind::<Integer,_>(node_id_peer2)
                .bind::<Text,_>(endpoint_peer1).bind::<Text,_>(endpoint_peer2)
                .bind::<Integer,_>(i32::from(*udp_port_peer1)).bind::<Integer,_>(i32::from(*udp_port_peer2))
                .bind::<diesel::sql_types::BigInt,_>(i64::from(*session_id_peer1)).bind::<diesel::sql_types::BigInt,_>(i64::from(*session_id_peer2))
                .bind::<Text,_>(cookie_peer1).bind::<Text,_>(cookie_peer2).bind::<Text,_>(security_mode)
                .bind::<Nullable<Integer>,_>(wireguard_tunnel_id).bind::<Integer,_>(mtu).execute(conn)?;
            diesel::insert_into(application_kv::table).values((application_kv::key.eq(format!("l2tp_active/{id}")), application_kv::value.eq("true"))).execute(conn)?;
        }
        Action::DeleteL2tpTunnel { id } => {
            diesel::delete(application_kv::table.find(format!("l2tp_active/{id}"))).execute(conn)?;
            diesel::sql_query("DELETE FROM l2tpv3_tunnels WHERE id=?").bind::<Integer,_>(id).execute(conn)?;
        }
        Action::UpdateMesh { id, .. } => {
            let (mesh, sharing, previous, move_links, l2tp) = edit.as_ref().expect("validated mesh edit");
            diesel::update(mesh_groups::table.find(mesh.id)).set((
                mesh_groups::name.eq(&mesh.name),
                mesh_groups::auto_wireguard.eq(mesh.auto_wireguard),
                mesh_groups::wireguard_family.eq(&mesh.wireguard_family),
                mesh_groups::auto_wireguard_mtu.eq(mesh.auto_wireguard_mtu),
                mesh_groups::auto_wireguard_fec.eq(mesh.auto_wireguard_fec),
                mesh_groups::auto_wireguard_faketcp.eq(mesh.auto_wireguard_faketcp),
            )).execute(conn)?;
            if *move_links {
                let stage = std::time::Instant::now();
                wireguard_profile = Some(crate::db::change_mesh_wireguard_families(conn, mesh, previous, *sharing, command.applied_at)?);
                wireguard_time = stage.elapsed();
            }
            if let Some(policy) = l2tp { crate::mesh_l2tp::set_policy(conn, *id, *policy)?; }
            if *move_links || l2tp.is_some() {
                let stage = std::time::Instant::now();
                crate::mesh_l2tp::reconcile(conn, None)?;
                l2tp_time = stage.elapsed();
            }
            if let Some(policy) = &openvpn_policy {
                crate::mesh_openvpn::set_policy(conn, *id, policy.as_ref().map(|(family, mtu)| (family.as_str(), *mtu)))?;
                crate::mesh_openvpn::reconcile(conn, None, command.applied_at)?;
            }
        }
        Action::SetMeshFec { id, fec } => {
            diesel::update(mesh_groups::table.find(id))
                .set(mesh_groups::auto_wireguard_fec.eq(fec))
                .execute(conn)?;
        }
        Action::SetMeshFaketcp { id, faketcp } => {
            diesel::update(mesh_groups::table.find(id))
                .set(mesh_groups::auto_wireguard_faketcp.eq(faketcp))
                .execute(conn)?;
        }
        Action::SetMeshMtu { id, mtu } => {
            diesel::update(mesh_groups::table.find(id))
                .set(mesh_groups::auto_wireguard_mtu.eq(mtu))
                .execute(conn)?;
            let mesh = mesh_groups::table.find(id).first(conn)?;
            let stage = std::time::Instant::now();
            wireguard_profile = Some(crate::db::move_mesh_wireguard(conn, &mesh, None, command.applied_at)?);
            wireguard_time = stage.elapsed();
        }
        Action::SetMeshWireguardSharing { id, dedicated_wireguard } => {
            let mesh = mesh_groups::table.find(id).first(conn)?;
            crate::db::move_mesh_wireguard(conn, &mesh, Some(!dedicated_wireguard), command.applied_at)?;
        }
        Action::AddMembership { mesh_id, node_id, group } => {
            crate::db::join_mesh_at(conn, *node_id, *mesh_id, *group, command.applied_at)?;
        }
        Action::RemoveMembership { mesh_id, node_id } => {
            diesel::delete(
                tunnel_intents::table
                    .filter(tunnel_intents::kind.eq("mesh"))
                    .filter(tunnel_intents::mesh_id.eq(mesh_id))
                    .filter(tunnel_intents::tunnel_id.eq_any(
                        wireguard_tunnels::table
                            .filter(wireguard_tunnels::node_id_peer1.eq(node_id).or(wireguard_tunnels::node_id_peer2.eq(node_id)))
                            .select(wireguard_tunnels::id),
                    )),
            ).execute(conn)?;
            diesel::delete(
                mesh_group_memberships::table
                    .filter(mesh_group_memberships::mesh_group_id.eq(mesh_id))
                    .filter(mesh_group_memberships::node_id.eq(node_id)),
            ).execute(conn)?;
        }
        Action::DeleteMesh { id } => {
            crate::mesh_openvpn::set_policy(conn, *id, None)?;
            crate::db::set_mesh_tunnel_sharing(conn, *id, true)?;
            invalidate_invites(
                conn,
                invites::override_join_mesh.eq(*id),
                "invite invalidated by mesh deletion",
            )?;
            diesel::delete(
                tunnel_intents::table
                    .filter(tunnel_intents::kind.eq("mesh"))
                    .filter(tunnel_intents::mesh_id.eq(id)),
            )
            .execute(conn)?;
            diesel::delete(
                mesh_group_memberships::table.filter(mesh_group_memberships::mesh_group_id.eq(id)),
            )
            .execute(conn)?;
            diesel::delete(mesh_groups::table.find(id)).execute(conn)?;
        }
        Action::DeleteNode { id } => {
            diesel::delete(application_kv::table.find(format!("features/{id}"))).execute(conn)?;
            diesel::sql_query("DELETE FROM application_kv WHERE key IN (SELECT 'l2tp_active/' || id FROM l2tpv3_tunnels WHERE node_id_peer1=? OR node_id_peer2=?)").bind::<Integer,_>(id).bind::<Integer,_>(id).execute(conn)?;
            diesel::sql_query("DELETE FROM l2tpv3_tunnels WHERE node_id_peer1=? OR node_id_peer2=?").bind::<Integer,_>(id).bind::<Integer,_>(id).execute(conn)?;
            diesel::sql_query("DELETE FROM l2tpv2_tunnels WHERE node_id_peer1=? OR node_id_peer2=?").bind::<Integer,_>(id).bind::<Integer,_>(id).execute(conn)?;
            diesel::sql_query("DELETE FROM openvpn_tunnels WHERE listener_node_id=?1 OR dialer_node_id=?1").bind::<Integer,_>(id).execute(conn)?;
            // Enrollment receipts retain identities from before control identities existed.
            diesel::sql_query("INSERT OR IGNORE INTO application_kv(key,value) SELECT 'node_revocation/' || peer_id, json_object('node_id', ?, 'revoked_at', ?) FROM node_control_identities WHERE node_id = ? UNION ALL SELECT 'node_revocation/' || substr(key,27), json_object('node_id', ?, 'revoked_at', ?) FROM application_kv WHERE substr(key,1,26)='control_enrollment_result/' AND json_extract(json_extract(value,'$.result'), '$.Enrolled.node_id') = ?")
                .bind::<Integer, _>(id).bind::<diesel::sql_types::Timestamp, _>(command.applied_at).bind::<Integer, _>(id)
                .bind::<Integer, _>(id).bind::<diesel::sql_types::Timestamp, _>(command.applied_at).bind::<Integer, _>(id)
                .execute(conn)?;
            let tunnels = wireguard_tunnels::table.filter(
                wireguard_tunnels::node_id_peer1
                    .eq(id)
                    .or(wireguard_tunnels::node_id_peer2.eq(id)),
            );
            diesel::delete(
                tunnel_intents::table.filter(
                    tunnel_intents::tunnel_id.eq_any(tunnels.select(wireguard_tunnels::id)),
                ),
            )
            .execute(conn)?;
            diesel::delete(tunnels).execute(conn)?;
            diesel::delete(
                mesh_group_memberships::table.filter(mesh_group_memberships::node_id.eq(id)),
            )
            .execute(conn)?;
            diesel::delete(application_kv::table.find(format!("wireguard_key/{id}"))).execute(conn)?;
            let prefix = format!("control_answer_result/{id}/");
            diesel::sql_query("DELETE FROM application_kv WHERE substr(key,1,length(?))=?")
                .bind::<Text, _>(&prefix).bind::<Text, _>(&prefix).execute(conn)?;
            diesel::delete(node_control_identities::table.find(id)).execute(conn)?;
            diesel::delete(nodes::table.find(id)).execute(conn)?;
        }
        Action::DeleteWireguardTunnel { tunnel_id } => {
            diesel::delete(tunnel_intents::table.filter(tunnel_intents::tunnel_id.eq(tunnel_id))).execute(conn)?;
        }
        Action::RemoveTunnelIntent { tunnel_id, kind } => {
            diesel::delete(
                tunnel_intents::table
                    .filter(tunnel_intents::tunnel_id.eq(tunnel_id))
                    .filter(tunnel_intents::kind.eq(match kind {
                        IntentKind::Manual => "manual",
                        IntentKind::Legacy => "legacy",
                    })),
            )
            .execute(conn)?;
        }
        _ => return Err("not a topology mutation".into()),
    }
    match &command.action {
        Action::AddMembership { node_id, .. } => {
            crate::mesh_openvpn::reconcile(conn, Some(*node_id), command.applied_at)?;
        }
        Action::RemoveMembership { node_id, .. } => {
            crate::mesh_l2tp::reconcile(conn, Some(*node_id))?;
            crate::mesh_openvpn::reconcile(conn, Some(*node_id), command.applied_at)?;
        }
        Action::DeleteMesh { .. } => {
            crate::mesh_l2tp::reconcile(conn, None)?;
            crate::mesh_openvpn::reconcile(conn, None, command.applied_at)?;
        }
        Action::DeleteNode { .. } => { crate::mesh_openvpn::reconcile(conn, None, command.applied_at)?; }
        Action::SetMeshMtu { .. } | Action::SetMeshWireguardSharing { .. } => {
            let stage = std::time::Instant::now();
            crate::mesh_l2tp::reconcile(conn, None)?;
            l2tp_time = stage.elapsed();
        }
        _ => {}
    }
    let cleanup_start = std::time::Instant::now();
    // No foreign-key cascade assumptions. Unknown ownership is preserved, never guessed away.
    diesel::delete(wireguard_tunnels::table.filter(ownership_check()))
    .execute(conn)?;
    crate::tunnel::remove_orphaned(conn)?;
    let cleanup_time = cleanup_start.elapsed();
    let after_start = std::time::Instant::now();
    let recipients = before.len();
    let mut affected = Vec::new();
    for (id, old) in before {
        if crate::db::control_identity_for_node(conn, id)
            .optional()?
            .is_some()
            && crate::db::topology_snapshot(conn, id, 0)? != old
        {
            crate::db::bump_control_revision_at(conn, id, command.applied_at)?;
            affected.push(id);
        }
    }
    if let Some(id) = mesh_edit {
        eprintln!("[mesh-mutation] mesh={id} recipients={recipients} affected={} ownership_ms={} before_snapshot_ms={} wireguard_ms={} l2tp_ms={} cleanup_ms={} after_snapshot_and_revisions_ms={} total_ms={}",
            affected.len(), ownership_time.as_millis(), before_time.as_millis(), wireguard_time.as_millis(), l2tp_time.as_millis(),
            cleanup_time.as_millis(), after_start.elapsed().as_millis(), started.elapsed().as_millis());
        if let Some(p) = wireguard_profile {
            eprintln!("[mesh-wireguard] mesh={id} scanned={} lookups={} moved={} reused={} created={} pool_loads={} address_allocations={} scan_ms={} lookup_ms={} movement_ms={} create_ms={} reuse_ms={} pool_load_ms={} allocate_ms={}",
                p.scanned, p.lookups, p.moved, p.reused, p.created, p.address_pool_loads, p.address_allocations,
                p.scan_time.as_millis(), p.lookup_time.as_millis(), p.move_time.as_millis(), p.create_time.as_millis(),
                p.reuse_time.as_millis(), p.address_pool_load_time.as_millis(), p.address_allocate_time.as_millis());
        }
    }
    Ok(Ok(Some(
        serde_json::json!({"committed":true,"affected_nodes":affected,"convergence":"polling"})
            .to_string(),
    )))
}

pub(crate) fn local_inventory(conn: &mut diesel::SqliteConnection, operation: Operation) -> Result<serde_json::Value, Error> {
    if !matches!(operation, Operation::Inventory | Operation::Status) { return Err("not a local inventory read".into()); }
    conn.transaction(|conn| read(conn, operation))
}

pub(crate) fn read(
    conn: &mut diesel::SqliteConnection,
    operation: Operation,
) -> Result<serde_json::Value, Error> {
    match operation {
        Operation::SessionRevoked(id) => {
            if !valid_session_id(&id) { return Err("invalid session ID".into()); }
            Ok(serde_json::json!(application_kv::table.find(format!("session_revocation/{id}"))
                .select(application_kv::key).first::<String>(conn).optional()?.is_some()))
        }
        Operation::Account => {
            #[derive(Deserialize, Serialize)]
            #[serde(deny_unknown_fields)]
            struct Account { username: String, password_hash: String }
            let value = application_kv::table.find("administrator/1")
                .select(application_kv::value).first::<String>(conn).optional()?;
            match value {
                Some(value) => Ok(serde_json::to_value(serde_json::from_str::<Account>(&value)?)?),
                None => Ok(serde_json::Value::Null),
            }
        }
        Operation::Inventory => {
            // Read timestamps as text to preserve SQLite's existing wire format, not Chrono's ISO format.
            let nodes = nodes::table.select((nodes::id, nodes::name,
                nodes::created_at, nodes::last_seen))
                .load::<(i32, String, TimestampText, Option<TimestampText>)>(conn)?
                .into_iter().map(|(id, name, created_at, last_seen)| {
                    let report = crate::db::client_report(conn, id)?;
                    let mut row = serde_json::json!({"id":id,"name":name,"created_at":created_at,"last_seen":last_seen,"features":report.as_ref().map(|r| r.features)});
                    if let Some(report) = report {
                        if let Some(version) = report.client_version { row["client_version"] = version.into(); }
                        if let Some(ports) = report.openvpn_listener_ports { row["openvpn_listener_ports"] = serde_json::to_value(ports)?; }
                    }
                    Ok(row)
                }).collect::<Result<Vec<_>, Error>>()?;
            let policies = crate::mesh_l2tp::policies(conn)?;
            let auto_openvpn = crate::mesh_openvpn::policies(conn)?;
            let meshes = mesh_groups::table.select((mesh_groups::id, mesh_groups::name,
                mesh_groups::auto_wireguard, mesh_groups::auto_wireguard_mtu, mesh_groups::auto_wireguard_fec, mesh_groups::auto_wireguard_faketcp, mesh_groups::wireguard_family, mesh_groups::topology))
                .load::<(i32, String, bool, i32, bool, bool, String, String)>(conn)?.into_iter()
                .map(|(id, name, auto_wireguard, mtu, fec, faketcp, wireguard_family, topology)| {
                    let [v2, v3] = policies.get(&id).copied().unwrap_or_default();
                    let mut row = serde_json::json!({"id":id,"name":name,"auto_wireguard":auto_wireguard,"mtu":mtu,"fec":fec,"faketcp":faketcp,"wireguard_family":wireguard_family,"auto_l2tp_v2":v2.is_some(),"auto_l2tp_v3":v3.is_some()});
                    row["topology"] = topology.into();
                    if let Some((family, mtu)) = auto_openvpn.get(&id) {
                        row["auto_openvpn"] = true.into();
                        row["openvpn_family"] = family.as_str().into();
                        row["openvpn_mtu"] = (*mtu).into();
                    }
                    if let Some(mtu) = v2.flatten() { row["auto_l2tp_v2_mtu"] = mtu.into(); }
                    if let Some(mtu) = v3.flatten() { row["auto_l2tp_v3_mtu"] = mtu.into(); }
                    if !crate::db::mesh_tunnel_sharing(conn, id)? { row["dedicated_wireguard"] = true.into(); }
                    Ok(row)
                }).collect::<Result<Vec<_>, Error>>()?;
            let memberships = mesh_group_memberships::table
                .select((mesh_group_memberships::mesh_group_id, mesh_group_memberships::node_id, mesh_group_memberships::mesh_group))
                .load::<(i32, i32, Option<String>)>(conn)?.into_iter()
                .map(|(mesh_id, node_id, group)| serde_json::json!({"mesh_id":mesh_id,"node_id":node_id,"group":group})).collect::<Vec<_>>();
            let invites = invites::table.select((invites::id, invites::created_at,
                invites::expires_at, invites::used_count, invites::max_uses, invites::override_join_mesh, invites::mesh_group))
                .load::<(i32, TimestampText, Option<TimestampText>, i32, Option<i32>, Option<i32>, Option<String>)>(conn)?.into_iter()
                .map(|(id, created_at, expires_at, used_count, max_uses, mesh_id, group)| serde_json::json!({"id":id,"created_at":created_at,"expires_at":expires_at,"used_count":used_count,"max_uses":max_uses,"mesh_id":mesh_id,"group":group})).collect::<Vec<_>>();
            let mut intents = BTreeMap::<i32, Vec<serde_json::Value>>::new();
            for (tunnel_id, kind, mesh_id) in tunnel_intents::table
                .order((tunnel_intents::tunnel_id, tunnel_intents::kind, tunnel_intents::mesh_id))
                .load::<(i32, String, i32)>(conn)? {
                let mesh_id = (kind == "mesh").then_some(mesh_id);
                intents.entry(tunnel_id).or_default().push(serde_json::json!({"kind":kind,"mesh_id":mesh_id}));
            }
            let mut live = application_kv::table.filter(application_kv::key.like("wireguard_stats/%"))
                .select((application_kv::key, application_kv::value)).load::<(String, String)>(conn)?
                .into_iter().collect::<BTreeMap<_, _>>();
            let tunnels = wireguard_tunnels::table.select((wireguard_tunnels::id,
                wireguard_tunnels::node_id_peer1, wireguard_tunnels::node_id_peer2,
                wireguard_tunnels::endpoint_peer1, wireguard_tunnels::endpoint_peer2,
                wireguard_tunnels::peer1_answered, wireguard_tunnels::peer2_answered,
                wireguard_tunnels::endpoint_ipv6, wireguard_tunnels::mtu))
                .load::<(i32, i32, i32, Option<String>, Option<String>, i16, i16, bool, i32)>(conn)?.into_iter()
                .map(|(id, node_id_peer1, node_id_peer2, endpoint_peer1, endpoint_peer2, peer1_answered, peer2_answered, ipv6, mtu)| {
                    let refresh_mode = crate::refresh::load(conn, id)?.mode;
                    let mut row = serde_json::json!({"id":id,"node_id_peer1":node_id_peer1,"node_id_peer2":node_id_peer2,
                        "endpoint_peer1":endpoint_peer1,"endpoint_peer2":endpoint_peer2,"ipv6":ipv6,"mtu":mtu,
                        "peer1_answered":cat4igp_shared::custom_type::WireguardAnswered::from(peer1_answered),
                        "peer2_answered":cat4igp_shared::custom_type::WireguardAnswered::from(peer2_answered),
                        "refresh_mode":refresh_mode,"intents":intents.remove(&id).unwrap_or_default()});
                    if let Some([a,b]) = crate::wireguard_ipv4::load(conn, id)? {
                        row["address_peer1"] = serde_json::json!(a);
                        row["address_peer2"] = serde_json::json!(b);
                    }
                    for (field, node) in [("live_peer1", node_id_peer1), ("live_peer2", node_id_peer2)] {
                        if let Some(report) = live.remove(&format!("wireguard_stats/{id}/{node}")) {
                            row[field] = serde_json::from_str(&report)?;
                        }
                    }
                    Ok(row)
                }).collect::<Result<Vec<_>, Error>>()?;
            Ok(serde_json::json!({"server_features":cat4igp_shared::control::FeatureSupport::server(),"nodes":nodes,"meshes":meshes,"memberships":memberships,"invites":invites,"tunnels":tunnels,"l2tp_tunnels":crate::db::l2tp_rows(conn)?,"l2tp_v2_tunnels":crate::db::l2tp_v2_rows(conn)?,"openvpn_tunnels":crate::openvpn::inventory(conn)?}))
        }
        Operation::Status => {
            Ok(serde_json::json!({
                "application_version": cat4igp_shared::compat::APPLICATION_VERSION,
                "features": cat4igp_shared::control::FeatureSupport::server(),
                "observation": "local applied inventory"
            }))
        }
        Operation::RevokeSession(_) | Operation::Mutate(_) => Err("not a read".into()),
    }
}

pub(crate) fn valid_session_id(id: &str) -> bool {
    uuid::Uuid::parse_str(id).is_ok_and(|parsed| parsed.to_string() == id)
}

pub(crate) fn revoke_session(conn: &mut diesel::SqliteConnection, id: &str) -> Result<(), Error> {
    if !valid_session_id(id) { return Err("invalid session ID".into()); }
    // ponytail: tombstones do not expire; add GC only with a verified cluster clock bound.
    diesel::insert_or_ignore_into(application_kv::table).values((
        application_kv::key.eq(format!("session_revocation/{id}")),
        application_kv::value.eq("true"),
    )).execute(conn)?;
    Ok(())
}

pub(crate) fn serving_receipt(
    conn: &mut diesel::SqliteConnection,
    request_id: &str,
    fingerprint: &str,
) -> Result<Option<Result<Option<String>, String>>, Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Receipt { fingerprint: String, result: String }
    let previous = application_kv::table.find(format!("administrator_result/{request_id}"))
        .select(application_kv::value).first::<String>(conn).optional()?
        .map(|value| serde_json::from_str::<Receipt>(&value)).transpose()?;
    previous
        .map(|receipt| {
            Ok(if receipt.fingerprint == fingerprint {
                serde_json::from_str(&receipt.result)?
            } else {
                Err("idempotency key conflict".into())
            })
        })
        .transpose()
}

pub(crate) fn save_receipt(conn: &mut diesel::SqliteConnection, request_id: &str, fingerprint: &str, result: &Result<Option<String>, String>) -> Result<(), Error> {
    diesel::insert_into(application_kv::table).values((
        application_kv::key.eq(format!("administrator_result/{request_id}")),
        application_kv::value.eq(serde_json::json!({"fingerprint":fingerprint,"result":serde_json::to_string(result)?}).to_string()),
    )).execute(conn)?;
    Ok(())
}

pub(crate) fn apply(
    conn: &mut diesel::SqliteConnection,
    command: &Mutation,
) -> Result<Result<Option<String>, String>, Error> {
    conn.transaction::<_, Error, _>(|conn| {
        if command.request_id.is_empty()
            || command.request_id.len() > 128
            || !command.request_id.is_ascii()
        {
            return Ok(Err("invalid idempotency key".into()));
        }
        let fingerprint = serde_json::to_string(&command.action)?;
        if let Some(previous) = serving_receipt(conn, &command.request_id, &fingerprint)? {
            return Ok(previous);
        }
        let result = match &command.action {
            Action::Bootstrap {
                username,
                password_hash,
            } => {
                if !valid_name(username) || PasswordHash::new(password_hash).is_err() {
                    Err("invalid administrator".into())
                } else if read(conn, Operation::Account)? != serde_json::Value::Null {
                    Err("administrator already exists".into())
                } else {
                    diesel::insert_into(application_kv::table)
                        .values((
                            application_kv::key.eq("administrator/1"),
                            application_kv::value.eq(serde_json::json!({"username":username,"password_hash":password_hash}).to_string()),
                        ))
                        .execute(conn)?;
                    Ok(Some("{\"committed\":true}".into()))
                }
            }
            Action::RenameNode { id, name } => {
                if *id <= 0 || !valid_name(name) {
                    Err("invalid node or name".into())
                } else if diesel::update(nodes::table.find(id))
                    .set(nodes::name.eq(name))
                    .execute(conn)?
                    != 1
                {
                    Err("node not found".into())
                } else {
                    Ok(Some("{\"committed\":true}".into()))
                }
            }
            Action::RenameMesh { id, name } => {
                if *id <= 0 || !valid_name(name) {
                    Err("invalid mesh or name".into())
                } else if diesel::update(mesh_groups::table.find(id))
                    .set(mesh_groups::name.eq(name))
                    .execute(conn)?
                    != 1
                {
                    Err("mesh not found".into())
                } else {
                    Ok(Some("{\"committed\":true}".into()))
                }
            }
            Action::InvalidateInvite { id } => {
                if *id <= 0
                    || !diesel::select(exists(invites::table.find(id))).get_result::<bool>(conn)?
                {
                    Err("invite not found".into())
                } else {
                    invalidate_invites(
                        conn,
                        invites::id.eq(*id).nullable(),
                        "invite invalidated by administrator",
                    )?;
                    Ok(Some("{\"committed\":true}".into()))
                }
            }
            Action::CreateMesh {
                name,
                auto_wireguard,
                mtu,
                fec,
                faketcp,
                wireguard_family,
                auto_l2tp_v2,
                auto_l2tp_v3,
                auto_l2tp_v2_mtu,
                auto_l2tp_v3_mtu,
                dedicated_wireguard,
                topology,
                auto_openvpn,
                openvpn_family,
                openvpn_mtu,
            } => {
                let family = wireguard_family.as_deref().unwrap_or("both");
                if openvpn_family.as_deref().is_some_and(|family| !*auto_openvpn || !crate::mesh_openvpn::valid_family(family)) {
                    Err("OpenVPN endpoint family requires Auto OpenVPN and must be ipv4, ipv6, or both".into())
                } else if openvpn_mtu.is_some_and(|mtu| !*auto_openvpn || !cat4igp_shared::control::OPENVPN_MTU_RANGE.contains(&mtu)) {
                    Err("OpenVPN MTU requires Auto OpenVPN and must be between 1280 and 9000".into())
                } else if !valid_name(name) || (!(1280..=9000).contains(mtu) && (*auto_wireguard || *mtu != 0))
                    || (!*auto_wireguard && (*fec || *faketcp || wireguard_family.is_some()))
                    || !matches!(family, "ipv4" | "ipv6" | "both")
                    || (!*auto_wireguard && (*auto_l2tp_v2 || *auto_l2tp_v3))
                    || (!*auto_wireguard && *dedicated_wireguard)
                    || auto_l2tp_v2_mtu.is_some_and(|mtu| !*auto_l2tp_v2 || !(1280..=65000).contains(&mtu))
                    || auto_l2tp_v3_mtu.is_some_and(|mtu| !*auto_l2tp_v3 || !(576..=65477).contains(&mtu))
                {
                    Err("invalid mesh name, MTU, or WireGuard family".into())
                } else {
                    let id = crate::db::next_management_id(conn, "mesh")?;
                    diesel::insert_into(mesh_groups::table)
                        .values((
                            mesh_groups::id.eq(id),
                            mesh_groups::name.eq(name),
                            mesh_groups::auto_wireguard.eq(auto_wireguard),
                            mesh_groups::auto_wireguard_fec.eq(fec),
                            mesh_groups::auto_wireguard_faketcp.eq(faketcp),
                            mesh_groups::wireguard_family.eq(family),
                            mesh_groups::topology.eq(topology.as_str()),
                            mesh_groups::auto_wireguard_mtu.eq(if *auto_wireguard {
                                *mtu
                            } else {
                                0
                            }),
                            mesh_groups::created_at.eq(command.applied_at),
                        ))
                        .execute(conn)?;
                    crate::mesh_l2tp::set_policy(conn, id, [auto_l2tp_v2.then_some(*auto_l2tp_v2_mtu), auto_l2tp_v3.then_some(*auto_l2tp_v3_mtu)])?;
                    if *auto_openvpn {
                        crate::mesh_openvpn::set_policy(conn, id, Some((openvpn_family.as_deref().unwrap_or("both"),
                            openvpn_mtu.unwrap_or(cat4igp_shared::control::OPENVPN_DEFAULT_MTU))))?;
                    }
                    if *dedicated_wireguard {
                        crate::db::set_mesh_tunnel_sharing(conn, id, false)?;
                    }
                    Ok(Some(
                        serde_json::json!({"committed":true,"mesh_id":id}).to_string(),
                    ))
                }
            }
            _ => apply_l2tp_addresses(conn, command)?,
        };
        save_receipt(conn, &command.request_id, &fingerprint, &result)?;
        Ok(result)
    })
}

pub(crate) async fn send(
    jobs: &crate::DatabaseSender,
    operation: Operation,
) -> Result<serde_json::Value, String> {
    let (reply, result) = tokio::sync::oneshot::channel();
    jobs.try_send(crate::DatabaseJob::Admin { operation, reply })
        .map_err(|_| "unavailable; outcome may be unknown")?;
    tokio::time::timeout(std::time::Duration::from_secs(12), result)
        .await
        .map_err(|_| "unavailable; outcome may be unknown")?
        .map_err(|_| "unavailable; outcome may be unknown")?
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Keys {
    #[serde(default)]
    origin: String,
    issuer: String,
    audience: String,
    active: String,
    keys: BTreeMap<String, String>,
}

pub(crate) fn load_keys() -> Result<Option<Arc<Keys>>, String> {
    let path = match std::env::var("ADMIN_JWT_CONFIG_FILE") {
        Ok(path) => path,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(_) => return Err("invalid admin configuration path".into()),
    };
    let keys: Keys = serde_json::from_slice(&protected_file(&path).map_err(|_| "invalid admin configuration")?)
        .map_err(|_| "invalid admin configuration")?;
    validate_keys(&keys).map_err(|_| "invalid admin configuration".to_owned())?;
    Ok(Some(Arc::new(keys)))
}

fn protected_file(path: &str) -> Result<Vec<u8>, Error> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    // O_NOFOLLOW prevents accepting a substituted symlink; inspect the opened inode.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(0x20000)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.mode() & 0o077 != 0 || meta.len() > 16_384 {
        return Err("secret file must be a regular owner-only file <=16KiB".into());
    }
    use std::io::Read;
    let mut bytes = Vec::new();
    file.take(16_385).read_to_end(&mut bytes)?;
    if bytes.len() > 16_384 {
        return Err("secret file too large".into());
    }
    Ok(bytes)
}

#[derive(Serialize, Deserialize)]
struct Claims {
    sub: String,
    jti: String,
    iss: String,
    aud: String,
    iat: u64,
    exp: u64,
}

#[cfg(test)]
pub(crate) fn test_credentials() -> (Arc<Keys>, String) {
    let keys = Keys {
        origin: "https://controller.example".into(), issuer: "test".into(), audience: "browser".into(),
        active: "a".into(), keys: BTreeMap::from([("a".into(), "01234567890123456789012345678901".into())]),
    };
    let now = chrono::Utc::now().timestamp() as u64;
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some("a".into());
    let claims = Claims { sub: "administrator:1".into(), jti: uuid::Uuid::new_v4().to_string(), iss: keys.issuer.clone(), aud: keys.audience.clone(), iat: now, exp: now + LIFE };
    let token = jsonwebtoken::encode(&header, &claims, &EncodingKey::from_secret(keys.keys["a"].as_bytes())).unwrap();
    (Arc::new(keys), token)
}

#[derive(Clone)]
struct Web {
    jobs: crate::DatabaseSender,
    keys: Arc<Keys>,
    hashing: Arc<tokio::sync::Semaphore>,
    trusted_proxy: Option<IpAddr>,
    attempts: Arc<std::sync::Mutex<LoginAttempts>>,
    inventory_events: tokio::sync::watch::Receiver<()>,
    inventory_subscribers: Arc<tokio::sync::Semaphore>,
    enrollment_links: Arc<std::sync::Mutex<enrollment_link::Store>>,
    enrollment_endpoints: tokio::sync::watch::Receiver<Vec<String>>,
}

// A trusted proxy must replace (not append to) X-Real-IP with the actual client IP.
fn client_ip(peer: IpAddr, headers: &HeaderMap, trusted_proxy: Option<IpAddr>) -> Option<IpAddr> {
    let ip = if Some(peer) == trusted_proxy {
        let mut values = headers.get_all("x-real-ip").iter();
        let value = values.next()?.to_str().ok()?;
        if values.next().is_some() { return None; }
        value.parse::<IpAddr>().ok()?
    } else {
        peer
    };
    Some(match ip {
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(ip) => IpAddr::V4(ip),
            None => {
                let mut octets = ip.octets();
                octets[8..].fill(0);
                IpAddr::V6(octets.into())
            }
        },
        ip => ip,
    })
}

#[derive(Default)]
struct LoginAttempts {
    clients: BTreeMap<IpAddr, (Instant, u32)>,
    // A conservative earliest start; resetting an existing bucket can make this stale.
    earliest: Option<Instant>,
}

fn allow_login(attempts: &mut LoginAttempts, ip: IpAddr, now: Instant) -> bool {
    const WINDOW: Duration = Duration::from_secs(60);
    const MAX_CLIENTS: usize = 16_384;
    if !attempts.clients.contains_key(&ip) {
        if attempts.clients.len() >= MAX_CLIENTS {
            // Avoid scanning the entire table for every rejected new address.
            if attempts.earliest.is_some_and(|start| now.saturating_duration_since(start) >= WINDOW) {
                attempts.clients.retain(|_, (start, _)| now.saturating_duration_since(*start) < WINDOW);
                attempts.earliest = attempts.clients.values().map(|(start, _)| *start).min();
            }
            // Active buckets must not be evicted: an address churn attack can fill the
            // table and deny new clients until a window expires, but cannot reset limits.
            if attempts.clients.len() >= MAX_CLIENTS { return false; }
        }
        attempts.earliest = Some(attempts.earliest.map_or(now, |start| start.min(now)));
    }
    let entry = attempts.clients.entry(ip).or_insert((now, 0));
    if now.saturating_duration_since(entry.0) >= WINDOW {
        *entry = (now, 0);
    }
    if entry.1 >= 10 { return false; }
    entry.1 += 1;
    true
}

fn cookie(headers: &HeaderMap) -> Option<&str> {
    let mut found = None;
    for header in headers.get_all(header::COOKIE) {
        for pair in header.to_str().ok()?.split(';') {
            let (name, value) = pair.trim().split_once('=')?;
            if name == COOKIE {
                if found.is_some() || value.is_empty() || value.len() > 4096 {
                    return None;
                }
                found = Some(value);
            }
        }
    }
    found
}

pub(crate) fn session_id(keys: &Keys, token: &str, now: u64) -> Option<String> {
    session_claims(keys, token, now).map(|claims| claims.jti)
}

fn session_claims(keys: &Keys, token: &str, now: u64) -> Option<Claims> {
    if token.is_empty() || token.len() > 4096 { return None; }
    let Ok(header) = jsonwebtoken::decode_header(token) else {
        return None;
    };
    if header.alg != Algorithm::HS256 {
        return None;
    }
    let Some(secret) = header.kid.as_ref().and_then(|id| keys.keys.get(id)) else {
        return None;
    };
    let mut validation = Validation::new(Algorithm::HS256);
    validation.set_issuer(&[&keys.issuer]);
    validation.set_audience(&[&keys.audience]);
    validation.set_required_spec_claims(&["sub", "iss", "aud", "exp", "iat"]);
    validation.leeway = 0;
    validation.validate_nbf = true;
    let Ok(data) = jsonwebtoken::decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &validation,
    ) else {
        return None;
    };
    (data.claims.sub == "administrator:1"
        && valid_session_id(&data.claims.jti)
        && data.claims.iat <= now
        && data.claims.exp > now
        && data.claims.exp.checked_sub(data.claims.iat) == Some(LIFE)).then_some(data.claims)
}

pub(crate) fn verify(keys: &Keys, token: &str, now: u64) -> bool { session_id(keys, token, now).is_some() }

fn localhost_http_origin(origin: &str, uri: &axum::http::Uri) -> bool {
    uri.scheme_str() == Some("http")
        && match uri.port_u16() {
            Some(port) if port != 0 => origin == format!("http://localhost:{port}"),
            None => origin == "http://localhost",
            _ => false,
        }
}

fn trusted_origin(configured: &str, headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|value| value.to_str().ok()) else {
        return false;
    };
    if configured.starts_with("https://") && origin == configured {
        return true;
    }
    let Ok(uri) = origin.parse::<axum::http::Uri>() else { return false };
    localhost_http_origin(origin, &uri)
        && headers.get(header::HOST).and_then(|host| host.to_str().ok())
            == uri.authority().map(|authority| authority.as_str())
}

async fn guard(State(web): State<Web>, request: Request, next: Next) -> Response {
    let mut response = guard_request(web, request, next).await;
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

async fn guard_request(web: Web, mut request: Request, next: Next) -> Response {
    let redeem = request.method() == axum::http::Method::POST
        && request.uri().path() == enrollment_link::REDEEM_PATH;
    if !redeem
        && !matches!(*request.method(), axum::http::Method::GET | axum::http::Method::HEAD)
        && !trusted_origin(&web.keys.origin, request.headers())
    {
        return failure(StatusCode::FORBIDDEN, "untrusted origin");
    }
    if request.method() == axum::http::Method::POST
        && request
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .map(str::trim)
            != Some("application/json")
    {
        return failure(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "application/json required",
        );
    }
    if !redeem && request.uri().path() != "/login" {
        let Some(claims) = cookie(request.headers()).and_then(|token| session_claims(&web.keys, token, chrono::Utc::now().timestamp() as u64)) else {
            return failure(StatusCode::UNAUTHORIZED, "unauthorized");
        };
        match send(&web.jobs, Operation::SessionRevoked(claims.jti.clone())).await {
            Ok(serde_json::Value::Bool(false)) => {},
            Ok(serde_json::Value::Bool(true)) => return failure(StatusCode::UNAUTHORIZED, "unauthorized"),
            _ => return failure(StatusCode::SERVICE_UNAVAILABLE, "authorization unavailable"),
        }
        if request.uri().path() == "/inventory/events" {
            request.extensions_mut().insert(Arc::new(claims));
        }
    }
    next.run(request).await
}

fn failure(status: StatusCode, message: &str) -> Response {
    (
        status,
        Json(serde_json::json!({"success":false,"message":message})),
    )
        .into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    username: String,
    password: String,
}

async fn login(State(web): State<Web>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Json(login): Json<Login>) -> Response {
    if login.username.is_empty()
        || login.username.len() > 256
        || login.password.is_empty()
        || login.password.len() > 1024
    {
        return failure(StatusCode::UNAUTHORIZED, "invalid credentials");
    }
    let Some(ip) = client_ip(peer.ip(), &headers, web.trusted_proxy) else {
        return failure(StatusCode::BAD_REQUEST, "client address unavailable");
    };
    if !allow_login(&mut web.attempts.lock().unwrap(), ip, Instant::now()) {
        return failure(StatusCode::TOO_MANY_REQUESTS, "login rate limited");
    }
    let Ok(permit) = web.hashing.clone().try_acquire_owned() else {
        return failure(StatusCode::TOO_MANY_REQUESTS, "login busy");
    };
    let account = match send(&web.jobs, Operation::Account).await {
        Ok(account) => account,
        Err(_) => {
            return failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "authoritative state unavailable",
            );
        }
    };
    let username = account["username"].as_str().unwrap_or("").to_owned();
    let hash = account["password_hash"].as_str().unwrap_or("").to_owned();
    let valid = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        PasswordHash::new(&hash).is_ok_and(|hash| {
            Argon2::default()
                .verify_password(login.password.as_bytes(), &hash)
                .is_ok()
        }) && username == login.username
    })
    .await
    .unwrap_or(false);
    if !valid {
        return failure(StatusCode::UNAUTHORIZED, "invalid credentials");
    }
    let now = chrono::Utc::now().timestamp() as u64;
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some(web.keys.active.clone());
    let claims = Claims {
        sub: "administrator:1".into(),
        jti: uuid::Uuid::new_v4().to_string(),
        iss: web.keys.issuer.clone(),
        aud: web.keys.audience.clone(),
        iat: now,
        exp: now + LIFE,
    };
    let Ok(token) = jsonwebtoken::encode(
        &header,
        &claims,
        &EncodingKey::from_secret(web.keys.keys[&web.keys.active].as_bytes()),
    ) else {
        return failure(StatusCode::SERVICE_UNAVAILABLE, "session unavailable");
    };
    (
        [(
            header::SET_COOKIE,
            format!("{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={LIFE}"),
        )],
        Json(serde_json::json!({"success":true,"subject":"administrator:1","expires_at":now+LIFE})),
    )
        .into_response()
}

async fn logout(State(web): State<Web>, headers: HeaderMap) -> Response {
    let Some(id) = cookie(&headers).and_then(|token| session_id(&web.keys, token, chrono::Utc::now().timestamp() as u64)) else {
        return failure(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    if send(&web.jobs, Operation::RevokeSession(id)).await.is_err() {
        return failure(StatusCode::SERVICE_UNAVAILABLE, "logout outcome unknown");
    }
    ([(header::SET_COOKIE, format!("{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"))], StatusCode::NO_CONTENT).into_response()
}

async fn inventory(State(web): State<Web>) -> Response {
    match send(&web.jobs, Operation::Inventory).await {
        Ok(mut value) => {
            value["enrollment_endpoints"] = serde_json::json!(*web.enrollment_endpoints.borrow());
            Json(value).into_response()
        }
        Err(_) => failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "authoritative state unavailable",
        ),
    }
}

async fn inventory_events_handler(State(web): State<Web>, axum::Extension(session): axum::Extension<Arc<Claims>>) -> Response {
    let Ok(subscription) = web.inventory_subscribers.clone().try_acquire_owned() else {
        return failure(StatusCode::SERVICE_UNAVAILABLE, "too many live inventory subscriptions");
    };
    use axum::response::sse::{Event, Sse};
    use std::convert::Infallible;
    let mut changes = web.inventory_events.clone();
    changes.borrow_and_update();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(session.exp.saturating_sub(chrono::Utc::now().timestamp() as u64));
    let state = (web.jobs, changes, session, deadline, subscription);
    let events = futures_util::stream::unfold(Some(state), |state| async move {
        let (jobs, mut changes, session, deadline, subscription) = state?;
        let expired = || Some((Ok::<_, Infallible>(Event::default().event("session-expired").data("{}")), None));
        let changed = tokio::select! {
            _ = tokio::time::sleep_until(deadline) => return expired(),
            _ = tokio::time::sleep(Duration::from_secs(8)) => false,
            result = changes.changed() => {
                result.ok()?;
                tokio::time::sleep(Duration::from_millis(250)).await;
                changes.borrow_and_update();
                true
            }
        };
        if tokio::time::Instant::now() >= deadline { return expired(); }
        let auth = tokio::time::timeout_at(deadline, send(&jobs, Operation::SessionRevoked(session.jti.clone()))).await;
        match auth {
            Ok(Ok(serde_json::Value::Bool(false))) => {},
            Ok(Ok(serde_json::Value::Bool(true))) | Err(_) => return expired(),
            _ => return None,
        }
        let event = if changed { Event::default().event("inventory").data("{}") } else { Event::default().comment("keepalive") };
        Some((Ok(event), Some((jobs, changes, session, deadline, subscription))))
    });
    use futures_util::StreamExt;
    let stream = futures_util::stream::once(async { Ok(Event::default().comment("ready")) }).chain(events);
    ([("x-accel-buffering", "no")], Sse::new(stream)).into_response()
}

async fn status(State(web): State<Web>) -> Response {
    match send(&web.jobs, Operation::Status).await {
        Ok(value) => Json(value).into_response(),
        Err(_) => failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "authoritative state unavailable",
        ),
    }
}

async fn invite(
    State(web): State<Web>,
    mut headers: HeaderMap,
    Json(payload): Json<cat4igp_shared::rest::operator::CreateInvitePayload>,
) -> Response {
    let Some(key) = headers
        .get("Idempotency-Key")
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty() && v.len() <= 100 && v.is_ascii())
    else {
        return failure(
            StatusCode::BAD_REQUEST,
            "Idempotency-Key required (1..100 ASCII bytes)",
        );
    };
    let scoped = format!("admin:1:invite:{key}");
    headers.insert("Idempotency-Key", scoped.parse().unwrap());
    crate::router::operator::create_invite(State(web.jobs), headers, Json(payload))
        .await
        .into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollmentBundleRequest {
    invitation_code: String,
    endpoints: Vec<String>,
}

async fn enrollment_bundle(
    State(web): State<Web>,
    Json(EnrollmentBundleRequest { invitation_code, endpoints }): Json<EnrollmentBundleRequest>,
) -> Response {
    use crate::EnrollmentBundleError;

    if !crate::enrollment_bundle::valid_invitation_code(&invitation_code) {
        return failure(StatusCode::BAD_REQUEST, "provide one invitation code (1–256 bytes)");
    }
    let unavailable = || failure(StatusCode::SERVICE_UNAVAILABLE, "enrollment bundle unavailable");
    let (reply, result) = tokio::sync::oneshot::channel();
    if web.jobs.try_send(crate::DatabaseJob::EnrollmentBundle { invitation_code, endpoints, reply }).is_err() {
        return unavailable();
    }
    match tokio::time::timeout(Duration::from_secs(12), result).await {
        Ok(Ok(Ok(bundle))) => Json(bundle).into_response(),
        Ok(Ok(Err(EnrollmentBundleError::InvalidEndpoints(message)))) => failure(StatusCode::BAD_REQUEST, &message),
        Ok(Ok(Err(EnrollmentBundleError::InactiveInvitation))) => failure(StatusCode::CONFLICT, "invitation is invalid, expired, or exhausted"),
        _ => unavailable(),
    }
}

async fn mutate(
    State(web): State<Web>,
    headers: HeaderMap,
    Json(action): Json<Action>,
) -> Response {
    if matches!(action, Action::Bootstrap { .. }) {
        return failure(StatusCode::FORBIDDEN, "bootstrap is local only");
    }
    let Some(key) = headers
        .get("Idempotency-Key")
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty() && v.len() <= 100 && v.is_ascii())
    else {
        return failure(
            StatusCode::BAD_REQUEST,
            "Idempotency-Key required (1..100 ASCII bytes)",
        );
    };
    match send(
        &web.jobs,
        Operation::Mutate(Mutation {
            request_id: format!("admin:1:{key}"),
            action,
            applied_at: chrono::Utc::now().naive_utc(),
        }),
    )
    .await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) if error.starts_with("unavailable") => failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "outcome unknown; retry with same key and payload",
        ),
        Err(error) => failure(StatusCode::CONFLICT, &error),
    }
}

fn validate_keys(keys: &Keys) -> Result<(), Error> {
    let valid_origin = keys.origin.is_empty() || keys.origin.parse::<axum::http::Uri>().is_ok_and(|uri| {
        localhost_http_origin(&keys.origin, &uri) ||
            (uri.scheme_str() == Some("https") && uri.authority().is_some()
                && uri.path_and_query().is_none_or(|p| p.as_str() == "/") && !keys.origin.ends_with('/'))
    });
    if !valid_origin
        || keys.issuer.is_empty()
        || keys.audience.is_empty()
        || keys.keys.is_empty()
        || keys.keys.len() > 4
        || !keys.keys.contains_key(&keys.active)
        || keys
            .keys
            .iter()
            .any(|(id, key)| id.is_empty() || id.len() > 64 || key.len() < 32 || key.len() > 256)
    {
        return Err("invalid JWT configuration".into());
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn localhost_http_requires_matching_authority() {
    for (origin, host, allowed) in [
        ("http://localhost", "localhost", true),
        ("http://localhost:8080", "localhost:8080", true),
        ("http://localhost:8080", "localhost:8081", false),
        ("http://localhost", "controller.example", false),
        ("http://localhost.evil.example", "localhost.evil.example", false),
        ("http://user@localhost:8080", "user@localhost:8080", false),
        ("http://localhost:8080/path", "localhost:8080", false),
        ("https://controller.example", "backend:8080", true),
        ("http://controller.example", "controller.example", false),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(header::ORIGIN, origin.parse().unwrap());
        headers.insert(header::HOST, host.parse().unwrap());
        assert_eq!(trusted_origin("https://controller.example", &headers), allowed, "{origin} → {host}");
    }
    let keys: Keys = serde_json::from_value(serde_json::json!({
        "issuer": "test", "audience": "browser", "active": "test", "keys": {"test": "a".repeat(32)}
    })).unwrap();
    validate_keys(&keys).unwrap();
}

pub(crate) async fn router(jobs: crate::DatabaseSender, inventory_events: tokio::sync::watch::Receiver<()>, enrollment_endpoints: tokio::sync::watch::Receiver<Vec<String>>) -> Result<Router, Error> {
    let Some(keys) = load_keys()? else { return Ok(Router::new()); };
    let trusted_proxy = match std::env::var("ADMIN_TRUSTED_PROXY_IP") {
        Ok(value) => Some(value.parse::<IpAddr>().map_err(|_| "invalid ADMIN_TRUSTED_PROXY_IP")?),
        Err(std::env::VarError::NotPresent) => None,
        Err(_) => return Err("invalid ADMIN_TRUSTED_PROXY_IP".into()),
    };
    if let Ok(path) = std::env::var("ADMIN_BOOTSTRAP_FILE") {
        let login: Login = serde_json::from_slice(&protected_file(&path)?)?;
        if login.username.trim().is_empty()
            || login.username.len() > 256
            || login.username.chars().any(char::is_control)
            || login.password.len() < 12
            || login.password.len() > 1024
        {
            return Err("invalid bootstrap credentials".into());
        }
        if send(&jobs, Operation::Account).await? != serde_json::Value::Null {
            return Err("administrator already exists; remove ADMIN_BOOTSTRAP_FILE".into());
        }
        let hash = tokio::task::spawn_blocking(move || {
            Argon2::default()
                .hash_password(
                    login.password.as_bytes(),
                    &SaltString::generate(&mut rand08::rngs::OsRng),
                )
                .map(|hash| (login.username, hash.to_string()))
                .map_err(|_| "password hashing failed")
        })
        .await??;
        send(
            &jobs,
            Operation::Mutate(Mutation {
                request_id: "bootstrap-administrator".into(),
                applied_at: chrono::Utc::now().naive_utc(),
                action: Action::Bootstrap {
                    username: hash.0,
                    password_hash: hash.1,
                },
            }),
        )
        .await?;
    }
    Ok(web_router(jobs, keys, trusted_proxy, inventory_events, enrollment_endpoints))
}

fn web_router(jobs: crate::DatabaseSender, keys: impl Into<Arc<Keys>>, trusted_proxy: Option<IpAddr>, inventory_events: tokio::sync::watch::Receiver<()>, enrollment_endpoints: tokio::sync::watch::Receiver<Vec<String>>) -> Router {
    let web = Web {
        jobs,
        keys: keys.into(),
        hashing: Arc::new(tokio::sync::Semaphore::new(2)),
        trusted_proxy,
        attempts: Arc::new(std::sync::Mutex::new(LoginAttempts::default())),
        inventory_events,
        inventory_subscribers: Arc::new(tokio::sync::Semaphore::new(32)),
        enrollment_links: enrollment_link::Store::shared(),
        enrollment_endpoints,
    };
    Router::new()
        .route("/login", post(login))
        .route(
            "/me",
            get(|| async { Json(serde_json::json!({"subject":"administrator:1"})) }),
        )
        .route("/logout", post(logout))
        .route("/inventory", get(inventory))
        .route("/inventory/events", get(inventory_events_handler))
        .route("/status", get(status))
        .route("/invites", post(invite))
        .route("/enrollment-bundle", post(enrollment_bundle))
        .route("/enrollment-link", post(enrollment_link::create))
        .route(enrollment_link::REDEEM_PATH, post(enrollment_link::redeem))
        .route("/actions", post(mutate))
        .layer(axum::middleware::from_fn_with_state(web.clone(), guard))
        .layer(axum::extract::DefaultBodyLimit::max(4096))
        .with_state(web)
}

#[cfg(test)]
pub(crate) async fn test_gateway(
    jobs: crate::DatabaseSender,
    keys: Arc<Keys>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let app = Router::new().nest(
        "/admin",
        web_router(
            jobs,
            keys,
            None,
            tokio::sync::watch::channel(()).1,
            tokio::sync::watch::channel(Vec::new()).1,
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    (
        address,
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
        }),
    )
}

#[cfg(test)]
pub(crate) async fn test_request(
    address: std::net::SocketAddr,
    path: &str,
    cookie: &str,
    body: Option<&str>,
) -> (u16, String, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
    let method = if body.is_some() { "POST" } else { "GET" };
    let body = body.unwrap_or("");
    socket.write_all(format!("{method} /admin/{path} HTTP/1.1\r\nHost: controller.example\r\nConnection: close\r\nOrigin: https://controller.example\r\nContent-Type: application/json\r\nCookie: {cookie}\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
    let mut bytes = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        socket.read_to_end(&mut bytes),
    )
    .await
    .unwrap()
    .unwrap();
    let text = String::from_utf8(bytes).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (
        head.split_whitespace().nth(1).unwrap().parse().unwrap(),
        head.into(),
        body.into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_client_identity_and_rate_limit() {
        let proxy: IpAddr = "192.0.2.1".parse().unwrap();
        let other: IpAddr = "192.0.2.2".parse().unwrap();
        let client: IpAddr = "198.51.100.1".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("x-real-ip", "198.51.100.1".parse().unwrap());
        assert_eq!(client_ip(other, &headers, Some(proxy)), Some(other));
        assert_eq!(client_ip(proxy, &headers, Some(proxy)), Some(client));
        headers.append("x-real-ip", "198.51.100.2".parse().unwrap());
        assert_eq!(client_ip(proxy, &headers, Some(proxy)), None);
        headers.clear();
        assert_eq!(client_ip(proxy, &headers, Some(proxy)), None);
        headers.insert("x-real-ip", "198.51.100.1, 198.51.100.2".parse().unwrap());
        assert_eq!(client_ip(proxy, &headers, Some(proxy)), None);
        let v6: IpAddr = "2001:db8:1234:5678:abcd::1".parse().unwrap();
        assert_eq!(client_ip(v6, &headers, None), Some("2001:db8:1234:5678::".parse().unwrap()));
        let mapped: IpAddr = "::ffff:198.51.100.1".parse().unwrap();
        assert_eq!(client_ip(mapped, &headers, None), Some(client));
        let mut attempts = LoginAttempts::default();
        let now = Instant::now();
        for _ in 0..10 { assert!(allow_login(&mut attempts, client, now)); }
        assert!(!allow_login(&mut attempts, client, now));
        assert!(allow_login(&mut attempts, other, now));
        assert!(allow_login(&mut attempts, client, now + Duration::from_secs(60)));
    }

    #[test]
    fn login_capacity_preserves_active_limits_and_reclaims_expired_buckets() {
        let mut attempts = LoginAttempts::default();
        let now = Instant::now();
        let client = |n: u32| IpAddr::V4(n.into());
        for _ in 0..10 { assert!(allow_login(&mut attempts, client(0), now)); }
        for n in 1..16_384 { assert!(allow_login(&mut attempts, client(n), now + Duration::from_secs(1))); }
        assert!(!allow_login(&mut attempts, client(16_384), now + Duration::from_secs(1)));
        assert!(!allow_login(&mut attempts, client(0), now + Duration::from_secs(1)));
        assert!(allow_login(&mut attempts, client(1), now + Duration::from_secs(1)));
        assert_eq!(attempts.clients.len(), 16_384);

        // Refresh the oldest bucket, making the cached earliest timestamp stale.
        let later = now + Duration::from_secs(60);
        assert!(allow_login(&mut attempts, client(0), later));
        assert!(!allow_login(&mut attempts, client(16_384), later));
        assert_eq!(attempts.clients.len(), 16_384);
        assert_eq!(attempts.earliest, Some(now + Duration::from_secs(1)));

        assert!(allow_login(&mut attempts, client(16_384), later + Duration::from_secs(1)));
        assert_eq!(attempts.clients.len(), 2);
        assert_eq!(attempts.clients[&client(0)].1, 1);
    }

    #[test]
    fn inventory_contract_and_node_revocation() {
        use diesel::connection::SimpleConnection;
        let mut conn = diesel::SqliteConnection::establish(":memory:").unwrap();
        crate::db::migrate(&mut conn, true).unwrap();
        assert_eq!(
            read(&mut conn, Operation::Account).unwrap(),
            serde_json::Value::Null
        );
        assert_eq!(
            read(&mut conn, Operation::Inventory).unwrap(),
            serde_json::json!({
                "server_features":cat4igp_shared::control::FeatureSupport::server(),
                "nodes":[],"meshes":[],"memberships":[],"invites":[],"tunnels":[],"l2tp_tunnels":[],"l2tp_v2_tunnels":[],"openvpn_tunnels":[]
            })
        );
        conn.batch_execute(r#"
            INSERT INTO nodes(id,name,auth_key,created_at,last_seen) VALUES
                (1,'a','secret','2026-10-20 12:34:56.123456',NULL),
                (2,'b','secret','2026-10-20 12:34:56','2026-10-20 13:00:00');
            INSERT INTO mesh_groups(id,name,auto_wireguard,auto_wireguard_mtu,created_at) VALUES(1,'mesh',1,1420,'2026-10-20 12:34:56');
            INSERT INTO mesh_group_memberships(mesh_group_id,node_id,created_at) VALUES(1,1,'2026-10-20 12:34:56');
            INSERT INTO invites(code,created_at,expires_at,max_uses,override_join_mesh) VALUES
                ('secret','2026-10-20 12:34:56',NULL,NULL,NULL),
                ('other','2026-10-20 12:34:56','2026-10-21 12:34:56',3,1);
            INSERT INTO wireguard_tunnels(id,node_id_peer1,node_id_peer2,endpoint_peer1,endpoint_peer2,endpoint_ipv6,mtu) VALUES
                (1,1,2,NULL,'[2001:db8::2]:1234',1,1420),(2,2,2,'192.0.2.1:42',NULL,0,1280);
            INSERT INTO tunnel_intents VALUES(1,'mesh',1),(1,'manual',0),(1,'legacy',0);
            INSERT INTO node_control_identities(node_id,peer_id,signing_key,encryption_key) VALUES(1,'current','signing','encryption');
            INSERT INTO application_kv VALUES('wireguard_key/2',json_object('public_key','peer-key','created_at','2026-01-01'));
            INSERT INTO application_kv VALUES
                ('control_enrollment_result/current',json_object('request_id','','fingerprint','f','result','{"Enrolled":{"node_id":1}}')),
                ('control_enrollment_result/legacy',json_object('request_id','','fingerprint','f','result','{"Enrolled":{"node_id":1}}')),
                ('control_enrollment_result/other',json_object('request_id','','fingerprint','f','result','{"Enrolled":{"node_id":2}}')),
                ('control_enrollment_result/rejected',json_object('request_id','','fingerprint','f','result','{"Rejected":"no"}'));
        "#).unwrap();
        let inventory = read(&mut conn, Operation::Inventory).unwrap();
        assert_eq!(
            inventory["nodes"],
            serde_json::json!([
                {"id":1,"name":"a","created_at":"2026-10-20 12:34:56.123456","last_seen":null,"features":null},
                {"id":2,"name":"b","created_at":"2026-10-20 12:34:56","last_seen":"2026-10-20 13:00:00","features":null}
            ])
        );
        assert_eq!(
            inventory["meshes"],
            serde_json::json!([{"id":1,"name":"mesh","topology":"full","auto_wireguard":true,"mtu":1420,"fec":false,"faketcp":false,"wireguard_family":"both","auto_l2tp_v2":false,"auto_l2tp_v3":false}])
        );
        assert_eq!(
            inventory["memberships"],
            serde_json::json!([{"mesh_id":1,"node_id":1,"group":null}])
        );
        assert_eq!(
            inventory["invites"],
            serde_json::json!([
                {"id":1,"created_at":"2026-10-20 12:34:56","expires_at":null,"used_count":0,"max_uses":null,"mesh_id":null,"group":null},
                {"id":2,"created_at":"2026-10-20 12:34:56","expires_at":"2026-10-21 12:34:56","used_count":0,"max_uses":3,"mesh_id":1,"group":null}
            ])
        );
        assert_eq!(
            inventory["tunnels"],
            serde_json::json!([
                {"id":1,"node_id_peer1":1,"node_id_peer2":2,"endpoint_peer1":null,"endpoint_peer2":"[2001:db8::2]:1234","ipv6":true,"mtu":1420,"refresh_mode":"current",
                    "peer1_answered":"Unanswered","peer2_answered":"Unanswered",
                    "intents":[{"kind":"legacy","mesh_id":null},{"kind":"manual","mesh_id":null},{"kind":"mesh","mesh_id":1}]},
                {"id":2,"node_id_peer1":2,"node_id_peer2":2,"endpoint_peer1":"192.0.2.1:42","endpoint_peer2":null,"ipv6":false,"mtu":1280,"refresh_mode":"current",
                    "peer1_answered":"Unanswered","peer2_answered":"Unanswered","intents":[]}
            ])
        );
        let command = Mutation {
            request_id: "delete".into(),
            action: Action::DeleteNode { id: 1 },
            applied_at: chrono::Utc::now().naive_utc(),
        };
        let result = apply(&mut conn, &command).unwrap();
        assert!(result.is_ok());
        assert_eq!(apply(&mut conn, &command).unwrap(), result);
        assert_eq!(
            [crate::db::identity_revoked(&mut conn, "current").unwrap(), crate::db::identity_revoked(&mut conn, "legacy").unwrap()],
            [true, true]
        );
        let remaining = read(&mut conn, Operation::Inventory).unwrap();
        assert_eq!(remaining["nodes"].as_array().unwrap().len(), 1);
        assert_eq!(remaining["tunnels"].as_array().unwrap().len(), 1);
        assert_eq!(remaining["tunnels"][0]["id"], 2);
        assert_eq!(
            remaining["tunnels"][0]["intents"],
            serde_json::json!([{"kind":"legacy","mesh_id":null}])
        );
    }

    // Isolate environment configuration in a child process; no unsafe set_var in parallel tests.
    #[tokio::test]
    async fn nested_router_authentication_and_rotation() {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        fn provision(path: &std::path::Path, active: &str, old: bool) {
            let mut keys = BTreeMap::from([("b", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")]);
            if old {
                keys.insert("a", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
            }
            std::fs::write(
                path,
                serde_json::to_vec(&serde_json::json!({
                    "origin":"https://controller.example", "issuer":"test", "audience":"browser",
                    "active":active, "keys":keys,
                }))
                .unwrap(),
            )
            .unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        if std::env::var_os("CAT4IGP_ADMIN_ROUTER_TEST").is_none() {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("keys.json");
            provision(&path, "a", true);
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "admin::tests::nested_router_authentication_and_rotation",
                    "--nocapture",
                ])
                .env("CAT4IGP_ADMIN_ROUTER_TEST", "1")
                .env("ADMIN_JWT_CONFIG_FILE", &path)
                .env_remove("ADMIN_BOOTSTRAP_FILE")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        async fn start(
            jobs: crate::DatabaseSender,
        ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
            let app = Router::new().nest("/admin", router(jobs, tokio::sync::watch::channel(()).1, tokio::sync::watch::channel(Vec::new()).1).await.unwrap());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
            });
            (address, server)
        }

        async fn request(
            address: std::net::SocketAddr,
            method: &str,
            path: &str,
            headers: &str,
            body: &str,
        ) -> (u16, String, String) {
            let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
            socket.write_all(format!("{method} /admin/{path} HTTP/1.1\r\nHost: controller.example\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n{body}", body.len()).as_bytes()).await.unwrap();
            let mut bytes = Vec::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                socket.read_to_end(&mut bytes),
            )
            .await
            .unwrap()
            .unwrap();
            let text = String::from_utf8(bytes).unwrap();
            let (head, body) = text.split_once("\r\n\r\n").unwrap();
            (
                head.split_whitespace().nth(1).unwrap().parse().unwrap(),
                head.to_owned(),
                body.to_owned(),
            )
        }

        let mut conn = diesel::SqliteConnection::establish(":memory:").unwrap();
        crate::db::migrate(&mut conn, true).unwrap();
        let password = "a sufficiently long password";
        let hash = Argon2::default()
            .hash_password(
                password.as_bytes(),
                &SaltString::generate(&mut rand08::rngs::OsRng),
            )
            .unwrap()
            .to_string();
        assert!(
            apply(
                &mut conn,
                &Mutation {
                    request_id: "bootstrap".into(),
                    applied_at: chrono::Utc::now().naive_utc(),
                    action: Action::Bootstrap {
                        username: "admin".into(),
                        password_hash: hash
                    },
                }
            )
            .unwrap()
            .is_ok()
        );
        let (jobs, mut work) = crate::database_channel(8);
        let worker = tokio::spawn(async move {
            let mut calls = (0, 0, 0);
            while let Some(job) = work.recv().await {
                let crate::DatabaseJob::Admin { operation, reply } = job else {
                    panic!("unexpected job")
                };
                let value = match operation {
                    Operation::Account => {
                        calls.0 += 1;
                        read(&mut conn, Operation::Account).unwrap()
                    }
                    Operation::Inventory => {
                        calls.1 += 1;
                        read(&mut conn, Operation::Inventory).unwrap()
                    }
                    Operation::Status => read(&mut conn, Operation::Status).unwrap(),
                    Operation::SessionRevoked(id) => read(&mut conn, Operation::SessionRevoked(id)).unwrap(),
                    Operation::RevokeSession(id) => { revoke_session(&mut conn, &id).unwrap(); serde_json::Value::Null },
                    Operation::Mutate(command) => {
                        calls.2 += 1;
                        let value = apply(&mut conn, &command).unwrap().unwrap().unwrap();
                        serde_json::from_str(&value).unwrap()
                    }
                };
                reply.send(Ok(value)).unwrap();
            }
            calls
        });
        let (first, server1) = start(jobs.clone()).await;
        let (second, server2) = start(jobs.clone()).await;
        let json = "Origin: https://controller.example\r\nContent-Type: application/json\r\n";
        let credentials = serde_json::json!({"username":"admin", "password":password}).to_string();
        assert_eq!(request(first, "GET", "inventory", "", "").await.0, 401);
        for headers in [
            "Content-Type: application/json\r\n",
            "Origin: https://evil.example\r\nContent-Type: application/json\r\n",
        ] {
            assert_eq!(
                request(first, "POST", "login", headers, &credentials)
                    .await
                    .0,
                403
            );
        }
        assert_eq!(
            request(
                first,
                "POST",
                "login",
                "Origin: https://controller.example\r\nContent-Type: text/plain\r\n",
                &credentials
            )
            .await
            .0,
            415
        );
        assert_eq!(request(first, "POST", "login", json, "{").await.0, 400);
        assert_eq!(
            request(first, "POST", "login", json, &" ".repeat(4097))
                .await
                .0,
            413
        );
        assert_eq!(
            request(
                first,
                "POST",
                "login",
                json,
                r#"{"username":"admin","password":"wrong"}"#
            )
            .await
            .0,
            401
        );
        let (status, headers, _) = request(first, "POST", "login", json, &credentials).await;
        // This must reach login without a cookie after Axum strips the /admin nesting prefix.
        assert_eq!(status, 200, "{headers}");
        assert!(headers.to_lowercase().contains("cache-control: no-store"));
        let set_cookie = headers
            .lines()
            .find_map(|line| line.strip_prefix("set-cookie: "))
            .unwrap();
        for flag in [
            "Path=/",
            "Secure",
            "HttpOnly",
            "SameSite=Strict",
            "Max-Age=900",
        ] {
            assert!(set_cookie.contains(flag));
        }
        assert!(!set_cookie.contains("Domain="));
        let cookie = set_cookie.split(';').next().unwrap();
        let auth = format!("Cookie: {cookie}\r\n");
        let bundle_request = r#"{"invitation_code":"live","endpoints":["controller.example:443"]}"#;
        assert_eq!(request(first, "POST", "enrollment-bundle", &format!(
            "{auth}Origin: https://evil.example\r\nContent-Type: application/json\r\n"
        ), bundle_request).await.0, 403);
        assert_eq!(
            request(
                first,
                "GET",
                "me",
                &format!("Cookie: {cookie}; {cookie}\r\n"),
                ""
            )
            .await
            .0,
            401
        );
        for address in [first, second] {
            let (status, _, body) = request(address, "GET", "me", &auth, "").await;
            assert_eq!(status, 200);
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&body).unwrap()["subject"],
                "administrator:1"
            );
        }
        let malicious = r#"{"action":"bootstrap","username":"attacker","password_hash":"invalid"}"#;
        let write = format!("{json}{auth}Idempotency-Key: mesh-test\r\n");
        assert_eq!(
            request(first, "POST", "actions", &write, malicious).await.0,
            403
        );
        let mesh =
            r#"{"action":"create_mesh","name":"test mesh","auto_wireguard":true,"mtu":1420}"#;
        let created = request(first, "POST", "actions", &write, mesh).await;
        assert_eq!(created.0, 200);
        assert_eq!(
            request(second, "POST", "actions", &write, mesh).await.2,
            created.2
        );
        let (status, _, body) = request(second, "GET", "inventory", &auth, "").await;
        assert_eq!(status, 200);
        let inventory: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(inventory["meshes"].as_array().unwrap().len(), 1);
        assert_eq!(inventory["meshes"][0]["name"], "test mesh");
        assert!(!body.contains("password_hash"));

        let path = std::env::var("ADMIN_JWT_CONFIG_FILE").unwrap();
        provision(std::path::Path::new(&path), "b", true);
        let (overlap, server3) = start(jobs.clone()).await;
        assert_eq!(request(overlap, "GET", "me", &auth, "").await.0, 200);
        let rotated = request(overlap, "POST", "login", json, &credentials).await;
        assert_eq!(rotated.0, 200);
        let new_cookie = rotated
            .1
            .lines()
            .find_map(|line| line.strip_prefix("set-cookie: "))
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        assert_eq!(
            jsonwebtoken::decode_header(new_cookie.split_once('=').unwrap().1)
                .unwrap()
                .kid
                .as_deref(),
            Some("b")
        );
        let new_auth = format!("Cookie: {new_cookie}\r\n");
        assert_eq!(request(second, "GET", "me", &new_auth, "").await.0, 200);
        provision(std::path::Path::new(&path), "b", false);
        let (retired, server4) = start(jobs.clone()).await;
        assert_eq!(request(retired, "GET", "me", &auth, "").await.0, 401);
        assert_eq!(request(retired, "GET", "me", &new_auth, "").await.0, 200);
        assert_eq!(
            request(retired, "POST", "logout", &new_auth, "{}").await.0,
            403
        );
        let logout = request(
            retired,
            "POST",
            "logout",
            &format!("{json}{new_auth}"),
            "{}",
        )
        .await;
        assert_eq!(logout.0, 204);
        assert_eq!(request(overlap, "GET", "me", &new_auth, "").await.0, 401);
        assert_eq!(request(overlap, "GET", "me", &auth, "").await.0, 200);
        assert!(logout.1.contains(&format!(
            "{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"
        )));
        assert_eq!(request(retired, "GET", "me", "", "").await.0, 401);

        let (unavailable_jobs, unavailable_work) = crate::database_channel(1);
        drop(unavailable_work);
        let (unavailable, server5) = start(unavailable_jobs).await;
        assert_eq!(
            request(unavailable, "POST", "login", json, &credentials)
                .await
                .0,
            503
        );
        assert_eq!(
            request(unavailable, "GET", "inventory", &new_auth, "")
                .await
                .0,
            503
        );
        let uncertain = request(
            unavailable,
            "POST",
            "actions",
            &format!("{json}{new_auth}Idempotency-Key: unknown\r\n"),
            mesh,
        )
        .await;
        assert_eq!(uncertain.0, 503);
        assert!(
            uncertain
                .2
                .contains("authorization unavailable")
        );

        for server in [server1, server2, server3, server4, server5] {
            server.abort();
            let _ = server.await;
        }
        drop(jobs);
        assert_eq!(
            worker.await.unwrap(),
            (3, 1, 2),
            "rejected requests must never reach the database"
        );
    }

    #[test]
    fn sessions_and_atomic_replay() {
        let now = chrono::Utc::now().timestamp() as u64;
        let keys = Keys {
            origin: "https://controller.example".into(),
            issuer: "test".into(),
            audience: "browser".into(),
            active: "a".into(),
            keys: BTreeMap::from([("a".into(), "01234567890123456789012345678901".into())]),
        };
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some("a".into());
        let mut claims = Claims {
            sub: "administrator:1".into(),
            jti: uuid::Uuid::new_v4().to_string(),
            iss: "test".into(),
            aud: "browser".into(),
            iat: now,
            exp: now + LIFE,
        };
        let encode = |claims: &Claims| {
            jsonwebtoken::encode(
                &header,
                claims,
                &EncodingKey::from_secret(keys.keys["a"].as_bytes()),
            )
            .unwrap()
        };
        assert!(verify(&keys, &encode(&claims), now));
        assert!(!verify(&keys, "invalid", now));
        claims.iss = "other".into();
        assert!(!verify(&keys, &encode(&claims), now));
        claims.iss = "test".into();
        claims.aud = "other".into();
        assert!(!verify(&keys, &encode(&claims), now));
        claims.aud = "browser".into();
        claims.sub = "other".into();
        assert!(!verify(&keys, &encode(&claims), now));
        claims.sub = "administrator:1".into();
        assert!(!verify(&keys, &encode(&claims), now + LIFE));
        claims.iat = now + 1;
        assert!(!verify(&keys, &encode(&claims), now));
        claims.iat = now;
        claims.exp += 1;
        assert!(!verify(&keys, &encode(&claims), now));
        let mut headers = HeaderMap::new();
        headers.append(
            header::COOKIE,
            "__Host-cat4igp=a; __Host-cat4igp=b".parse().unwrap(),
        );
        assert!(cookie(&headers).is_none());
        let mut conn = diesel::SqliteConnection::establish(":memory:").unwrap();
        crate::db::migrate(&mut conn, true).unwrap();
        let command = Mutation {
            request_id: "check".into(),
            applied_at: chrono::Utc::now().naive_utc(),
            action: Action::CreateMesh {
                name: "mesh".into(),
                auto_wireguard: true,
                mtu: 1420,
                fec: false,
                faketcp: false,
                wireguard_family: None,
                auto_l2tp_v2: false,
                auto_l2tp_v3: false,
                auto_l2tp_v2_mtu: None, auto_l2tp_v3_mtu: None,
                dedicated_wireguard: false,
                topology: Default::default(),
                auto_openvpn: false,
                openvpn_family: None,
                openvpn_mtu: None,
            },
        };
        let first = apply(&mut conn, &command).unwrap();
        assert!(first.is_ok());
        assert_eq!(first, apply(&mut conn, &command).unwrap());
        let changed = Mutation {
            action: Action::RenameNode {
                id: 1,
                name: "renamed".into(),
            },
            ..command
        };
        assert!(apply(&mut conn, &changed).unwrap().is_err());
        assert_eq!(
            read(&mut conn, Operation::Inventory).unwrap()["meshes"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let hash = Argon2::default()
            .hash_password(
                b"a sufficiently long password",
                &SaltString::generate(&mut rand08::rngs::OsRng),
            )
            .unwrap()
            .to_string();
        let bootstrap = Mutation {
            request_id: "bootstrap".into(),
            action: Action::Bootstrap {
                username: "admin".into(),
                password_hash: hash,
            },
            applied_at: chrono::Utc::now().naive_utc(),
        };
        assert!(apply(&mut conn, &bootstrap).unwrap().is_ok());
        assert!(
            apply(
                &mut conn,
                &Mutation {
                    request_id: "duplicate".into(),
                    ..bootstrap
                }
            )
            .unwrap()
            .is_err()
        );
    }
}
