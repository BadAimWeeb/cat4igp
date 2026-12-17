//! Reconciles controller-provisioned direct OpenVPN TCP tunnels.
//!
//! A tunnel absent from the snapshot (deletion or peer revocation), changed in
//! any field (including the peer pin), whose process exited, or whose local
//! certificate pin changed is stopped before anything is recreated. A stop that
//! cannot prove process exit and device removal stays `cleanup_pending`.
use super::DaemonMemory;
use super::wireguard::MANAGED_IPV4_PROTOCOL;
use crate::config::TcpPortRange;
use crate::tunnel::openvpn::{self, Capability, OpenvpnProcess, Timing};
use crate::tunnel::openvpn::identity::{self, Material};
use cat4igp_shared::control::{OPENVPN_LISTENER_PORT_LIMIT, OPENVPN_STUN_CANDIDATE_LIMIT, OpenvpnFingerprint, OpenvpnListenerPorts, OpenvpnTcpCandidate, OpenvpnTcpFailure, OpenvpnTransport, OpenvpnTunnelInfo, TopologySnapshot};
use futures_util::TryStreamExt;
use std::{collections::{HashMap, HashSet}, io, net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr}, time::Duration};
use tokio::time::Instant;

const INTERFACE_TIMEOUT: Duration = Duration::from_secs(10);

const PORT_SCAN_BUDGET: usize = 256;
const TCP_STUN_REFRESH: Duration = Duration::from_secs(4 * 60);
const TCP_STUN_TTL: Duration = Duration::from_secs(5 * 60);
const TCP_STUN_RETRY: Duration = Duration::from_secs(2 * 60);
const TCP_DIAL_FAILURE: Duration = Duration::from_secs(90);

#[derive(Default)]
struct TcpStunFamily {
    entries: HashMap<u16, TcpStunEntry>,
    probing: bool,
    next_port: Option<u16>,
}

struct TcpStunEntry {
    observation: Option<(SocketAddr, Instant)>,
    next_probe: Instant,
}

impl TcpStunFamily {
    fn report(&mut self, free: &[u16], claimed: impl Iterator<Item = u16>, now: Instant)
        -> (Vec<OpenvpnTcpCandidate>, Vec<u16>)
    {
        // Keep only observations for offered ports and up to one report's
        // worth of claims. Never schedule work on an assigned port.
        let held = claimed.filter(|port| self.entries.get(port).is_some_and(|entry| entry.observation.is_some()))
            .take(OPENVPN_STUN_CANDIDATE_LIMIT).collect::<Vec<_>>();
        self.entries.retain(|port, _| free.contains(port) || held.contains(port));
        let mut candidates: Vec<_> = free.iter().filter_map(|&local_port| {
            let (endpoint, expires) = self.entries.get(&local_port)?.observation?;
            (now < expires).then_some(OpenvpnTcpCandidate { local_port, endpoint })
        }).take(OPENVPN_STUN_CANDIDATE_LIMIT).collect();
        if !held.is_empty() {
            candidates.truncate(OPENVPN_STUN_CANDIDATE_LIMIT - 1);
            candidates.extend(held.into_iter().take(OPENVPN_STUN_CANDIDATE_LIMIT - candidates.len()).map(|local_port| {
                OpenvpnTcpCandidate { local_port, endpoint: self.entries[&local_port].observation.unwrap().0 }
            }));
        }
        let mut batch = Vec::new();
        if !self.probing {
            // Refresh known working ports first, then rotate through untested
            // offers if failed or claimed ports leave capacity to discover more.
            batch.extend(free.iter().copied().filter(|port| self.entries.get(port).is_some_and(|entry|
                now >= entry.next_probe && entry.observation.is_some())).take(OPENVPN_STUN_CANDIDATE_LIMIT));
            let slots = OPENVPN_STUN_CANDIDATE_LIMIT.saturating_sub(candidates.len().max(batch.len()));
            let start = self.next_port.and_then(|next| free.iter().position(|&port| port == next)).unwrap_or(0);
            for index in (start..free.len()).chain(0..start).filter(|&index| self.entries.get(&free[index]).is_none_or(|entry|
                now >= entry.next_probe && entry.observation.is_none())).take(slots)
            {
                batch.push(free[index]);
                self.next_port = Some(free[(index + 1) % free.len()]);
            }
            self.probing = !batch.is_empty();
        }
        (candidates, batch)
    }

    fn complete(&mut self, port: u16, now: Instant, endpoint: Option<SocketAddr>) -> bool {
        let entry = self.entries.entry(port).or_insert(TcpStunEntry { observation: None, next_probe: now });
        let changed = endpoint.is_some_and(|endpoint| entry.observation.is_none_or(|(previous, expires)| previous != endpoint || now >= expires));
        if let Some(endpoint) = endpoint {
            entry.observation = Some((endpoint, now + TCP_STUN_TTL));
        } else if entry.observation.is_some_and(|(_, expires)| now >= expires) {
            entry.observation = None;
        }
        entry.next_probe = now + if endpoint.is_some() { TCP_STUN_REFRESH } else { TCP_STUN_RETRY };
        changed
    }
}

#[derive(Default)]
pub(super) struct PortOfferState {
    desired: Vec<(i32, SocketAddr)>,
    assigned_ports: HashSet<u16>,
    desired_cursor: usize,
    next_port: [Option<u16>; 2],
    tcp_stun: [TcpStunFamily; 2],
}

fn probe_listener(bind: SocketAddr) -> io::Result<()> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::for_address(bind), Type::STREAM, Some(Protocol::TCP))?;
    if bind.is_ipv6() { socket.set_only_v6(true)?; }
    socket.set_reuse_address(true)?;
    socket.bind(&bind.into())?;
    socket.listen(1)
}

fn scan_ports(range: TcpPortRange, cursor: &mut Option<u16>, mut available: impl FnMut(u16) -> bool) -> Vec<u16> {
    let min = u32::from(range.min);
    let width = range.max - min;
    let start = u32::from(cursor.filter(|&port| range.contains(port)).unwrap_or(range.min)) - min;
    let steps = width.min(PORT_SCAN_BUDGET as u32);
    let mut offers = Vec::new();
    for step in 0..steps {
        let port = (min + (start + step) % width) as u16;
        if available(port) {
            offers.push(port);
            if offers.len() == OPENVPN_LISTENER_PORT_LIMIT { return offers; }
        }
    }
    // Keep a full list stable; move past occupied stretches if it could not fill.
    *cursor = Some((min + (start + steps) % width) as u16);
    offers
}

pub(super) struct ActiveOpenvpn {
    info: OpenvpnTunnelInfo,
    process: OpenvpnProcess,
    local_pin: OpenvpnFingerprint,
    interface_pending: bool,
    cleanup_pending: bool,
}

impl ActiveOpenvpn {
    fn dial_failure(&self, now: Instant) -> Option<OpenvpnTcpFailure> {
        let OpenvpnTransport::Dialer { remote } = self.info.transport else { return None; };
        (!self.cleanup_pending && self.process.initial_connection_overdue(now, TCP_DIAL_FAILURE))
            .then_some(OpenvpnTcpFailure { tunnel_id: self.info.tunnel_id, endpoint: remote })
    }
}

struct ConnectionTask(tokio::task::JoinHandle<()>);
impl Drop for ConnectionTask { fn drop(&mut self) { self.0.abort(); } }

fn pair(info: &OpenvpnTunnelInfo) -> [Ipv4Addr; 2] { [info.local_address, info.peer_address] }

/// Snapshot-local conflicts the controller should already have prevented.
fn snapshot_conflict(snapshot: &TopologySnapshot, info: &OpenvpnTunnelInfo) -> Option<&'static str> {
    let others = snapshot.openvpn_tunnels.iter().filter(|other| !std::ptr::eq(*other, info));
    for other in others {
        if other.tunnel_id == info.tunnel_id { return Some("duplicate OpenVPN tunnel id"); }
        if pair(other).iter().any(|ip| pair(info).contains(ip)) { return Some("OpenVPN /31 pair reused by another OpenVPN tunnel"); }
        if let (OpenvpnTransport::Listener { bind: a }, OpenvpnTransport::Listener { bind: b }) = (&other.transport, &info.transport) {
            if a.port() == b.port() && a.is_ipv4() == b.is_ipv4() && (a.ip() == b.ip() || a.ip().is_unspecified() || b.ip().is_unspecified()) {
                return Some("OpenVPN listener address reused");
            }
        }
    }
    let wireguard = snapshot.tunnels.iter().filter_map(|t| t.local_address);
    if wireguard.flat_map(|ip| [ip, Ipv4Addr::from(u32::from(ip) ^ 1)]).any(|ip| pair(info).contains(&ip)) {
        return Some("OpenVPN /31 pair overlaps a managed WireGuard pair");
    }
    None
}

/// Refuses link addresses already present on any interface; we never adopt them.
async fn reject_existing_addresses(info: &OpenvpnTunnelInfo) -> Result<(), String> {
    use rtnetlink::packet_route::address::AddressAttribute;
    let (connection, handle, _) = rtnetlink::new_connection().map_err(|e| e.to_string())?;
    let _task = ConnectionTask(tokio::spawn(connection));
    let mut addresses = handle.address().get().execute();
    while let Some(address) = addresses.try_next().await.map_err(|e| e.to_string())? {
        if address.attributes.iter().any(|a| matches!(a, AddressAttribute::Address(IpAddr::V4(ip)) | AddressAttribute::Local(IpAddr::V4(ip)) if pair(info).contains(ip))) {
            return Err(format!("OpenVPN link address {} or {} already exists on this host", info.local_address, info.peer_address));
        }
    }
    Ok(())
}

/// Same /31 handling as managed WireGuard pairs, for both TUN and TAP.
async fn configure_link(interface: &str, local: Ipv4Addr, mtu: u16) -> Result<(), String> {
    use rtnetlink::packet_route::address::AddressAttribute;
    crate::interface::link_up_with_mtu(interface.to_owned(), mtu.into()).await.map_err(|e| format!("setting {interface} up: {e}"))?;
    let (connection, handle, _) = rtnetlink::new_connection().map_err(|e| e.to_string())?;
    let _task = ConnectionTask(tokio::spawn(connection));
    let index = handle.link().get().match_name(interface.to_owned()).execute().try_next().await
        .map_err(|e| e.to_string())?.ok_or("OpenVPN interface missing")?.header.index;
    let mut request = handle.address().add(index, local.into(), 31);
    // RFC 3021: no broadcast on a /31; rtnetlink would synthesize the peer.
    request.message_mut().attributes.retain(|a| !matches!(a, AddressAttribute::Broadcast(_)));
    request.message_mut().attributes.push(AddressAttribute::Protocol(MANAGED_IPV4_PROTOCOL));
    request.execute().await.map_err(|e| format!("adding {local}/31 to {interface}: {e}"))
}

impl DaemonMemory {
    /// Probes the executable once per process; re-validates local material each call.
    pub(super) fn openvpn_support(&self) -> Result<(Capability, Material<'_>), String> {
        let config = self.openvpn_config.as_ref()
            .ok_or("OpenVPN is disabled in client configuration")?;
        let capability = self.openvpn_capability
            .get_or_init(|| openvpn::probe(std::env::var_os("PATH").as_deref()))
            .clone()?;
        let material = identity::load(config, &self.openvpn_data_dir).map_err(|e| e.to_string())?;
        Ok((capability, material))
    }

    pub(in crate::daemon) async fn openvpn_listener_ports(&self) -> (OpenvpnListenerPorts, [Vec<u16>; 2]) {
        let active = self.openvpn.lock().await;
        let mut state = self.openvpn_port_offers.lock().await;
        let range = self.openvpn_tcp_port_range;
        let mut report = OpenvpnListenerPorts::default();
        let count = state.desired.len();
        let start = state.desired_cursor;
        let mut steps = 0;
        let mut probes = 0;
        while steps < count && probes < PORT_SCAN_BUDGET && report.unavailable.len() < OPENVPN_LISTENER_PORT_LIMIT {
            let (id, bind) = state.desired[(start + steps) % count];
            steps += 1;
            let port = bind.port();
            let unavailable = if !range.contains(port) {
                true
            } else if active.get(&id).is_some_and(|entry| entry.process.failure().is_none()
                && matches!(entry.info.transport, OpenvpnTransport::Listener { bind: current } if current == bind)) {
                // A still-owned socket is not an external bind conflict.
                false
            } else {
                probes += 1;
                probe_listener(bind).is_err_and(|error| error.kind() == io::ErrorKind::AddrInUse)
            };
            if unavailable && !report.unavailable.contains(&port) { report.unavailable.push(port); }
        }
        if count != 0 { state.desired_cursor = (start + steps) % count; }
        let now = Instant::now();
        report.failed_tcp_endpoints.extend(active.values().filter_map(|entry| entry.dial_failure(now))
            .take(OPENVPN_LISTENER_PORT_LIMIT));

        // The controller reserves assigned port numbers across both families.
        // Leave all offer slots for new assignments.
        let PortOfferState { assigned_ports, next_port, desired, tcp_stun, .. } = &mut *state;
        let available = |wildcard, port| !assigned_ports.contains(&port) && probe_listener(SocketAddr::new(wildcard, port)).is_ok();
        report.ipv4 = scan_ports(range, &mut next_port[0], |port| available(Ipv4Addr::UNSPECIFIED.into(), port));
        report.ipv6 = scan_ports(range, &mut next_port[1], |port| available(Ipv6Addr::UNSPECIFIED.into(), port));
        let unavailable = &report.unavailable;
        let claimed = |ipv6| desired.iter().filter_map(move |&(_, bind)| {
            (bind.is_ipv6() == ipv6 && range.contains(bind.port()) && !unavailable.contains(&bind.port())).then_some(bind.port())
        });
        let (ipv4, batch_v4) = tcp_stun[0].report(&report.ipv4, claimed(false), now);
        let (ipv6, batch_v6) = tcp_stun[1].report(&report.ipv6, claimed(true), now);
        report.tcp_ipv4 = ipv4;
        report.tcp_ipv6 = ipv6;
        (report, [batch_v4, batch_v6])
    }

    pub(in crate::daemon) async fn probe_openvpn_tcp(&self, ports: Vec<u16>, ipv6: bool, servers: &[SocketAddr]) -> bool {
        let state = &self.openvpn_port_offers;
        let mut changed = false;
        for port in ports {
            let mapping = {
                let state = state.lock().await;
                if state.assigned_ports.contains(&port) { continue; }
                (servers.len() >= 2).then(|| super::super::openvpn_stun::tcp_mapping(servers, port, ipv6))
            };
            let endpoint = match mapping { Some(mapping) => mapping.await, None => None };
            let mut state = state.lock().await;
            if !state.assigned_ports.contains(&port) {
                changed |= state.tcp_stun[usize::from(ipv6)].complete(port, Instant::now(), endpoint);
            }
        }
        state.lock().await.tcp_stun[usize::from(ipv6)].probing = false;
        changed
    }

    pub(super) async fn cleanup_openvpn(&self) -> Result<(), String> {
        self.remove_openvpn_where(|_| true).await
    }

    async fn remove_openvpn_where(&self, mut stale: impl FnMut(&ActiveOpenvpn) -> bool) -> Result<(), String> {
        let mut active = self.openvpn.lock().await;
        let ids: Vec<_> = active.iter().filter(|(_, entry)| stale(entry)).map(|(id, _)| *id).collect();
        let mut errors = Vec::new();
        for id in ids {
            let entry = active.get_mut(&id).unwrap();
            entry.cleanup_pending = true;
            match entry.process.stop().await {
                Ok(()) => { active.remove(&id); }
                Err(error) => errors.push(format!("failed to stop OpenVPN {id}: {error}")),
            }
        }
        if errors.is_empty() { Ok(()) } else { Err(errors.join("; ")) }
    }

    pub(super) async fn remove_stale_openvpn(&self, snapshot: &TopologySnapshot) -> Result<(), String> {
        let local_pin = self.openvpn_config.as_ref()
            .and_then(|config| identity::load(config, &self.openvpn_data_dir).ok().map(|material| material.pin));
        self.remove_openvpn_where(|entry| {
            !snapshot.openvpn_tunnels.iter().any(|info| *info == entry.info && snapshot_conflict(snapshot, info).is_none())
                || entry.cleanup_pending || entry.process.failure().is_some() || local_pin != Some(entry.local_pin)
        }).await
    }

    pub(super) async fn reconcile_openvpn(&self, snapshot: &TopologySnapshot) -> (Result<(), String>, bool) {
        let mut active = self.openvpn.lock().await;
        let assignments_released;
        {
            let mut state = self.openvpn_port_offers.lock().await;
            let previous = std::mem::take(&mut state.assigned_ports);
            let PortOfferState { desired, assigned_ports, desired_cursor, next_port, .. } = &mut *state;
            desired.clear();
            for info in &snapshot.openvpn_tunnels {
                if let OpenvpnTransport::Listener { bind } = info.transport {
                    desired.push((info.tunnel_id, bind));
                    assigned_ports.insert(bind.port());
                }
            }
            assignments_released = previous.iter().any(|port| !assigned_ports.contains(port));
            if assignments_released {
                // Look at freshly freed ports first, even if the scan cursor was elsewhere.
                let released = previous.into_iter().filter(|port| !assigned_ports.contains(port) && self.openvpn_tcp_port_range.contains(*port)).min();
                if released.is_some() { *next_port = [released; 2]; }
            }
            if *desired_cursor >= desired.len() { *desired_cursor = 0; }
        }

        let mut errors = Vec::new();
        let mut seen = HashSet::new();
        for info in &snapshot.openvpn_tunnels {
            if !seen.insert(info.tunnel_id) { continue; }
            if let Some(entry) = active.get_mut(&info.tunnel_id) {
                if !entry.interface_pending || entry.cleanup_pending { continue; }
                match entry.process.wait_for_interface(Duration::ZERO).await {
                    Ok(()) => match configure_link(entry.process.interface(), info.local_address, info.mtu).await {
                        Ok(()) => entry.interface_pending = false,
                        Err(error) => {
                            entry.cleanup_pending = true;
                            errors.push(format!("OpenVPN {}: {error}", info.tunnel_id));
                        }
                    },
                    Err(error) if error.kind() == io::ErrorKind::TimedOut => {},
                    Err(error) => errors.push(format!("OpenVPN {}: {error}", info.tunnel_id)),
                }
                continue;
            }
            let result: Result<ActiveOpenvpn, String> = async {
                let interface = openvpn::validate(info).map_err(|e| e.to_string())?;
                if let Some(conflict) = snapshot_conflict(snapshot, info) { return Err(conflict.into()); }
                if let OpenvpnTransport::Listener { bind } = &info.transport {
                    if !self.openvpn_tcp_port_range.contains(bind.port()) {
                        return Err(format!("listener TCP port {} is outside tcp_port_range ({}..{})", bind.port(),
                            self.openvpn_tcp_port_range.min, self.openvpn_tcp_port_range.max));
                    }
                }
                let (capability, material) = self.openvpn_support()?;
                reject_existing_addresses(info).await?;
                let args = openvpn::arguments(info, &material.certificate, &material.private_key, &capability).map_err(|e| e.to_string())?;
                let process = OpenvpnProcess::start(&capability.program, interface.clone(), args, Timing::default())
                    .map_err(|e| format!("starting openvpn: {e}"))?;
                let ip_dialer = matches!(info.transport, OpenvpnTransport::Dialer { .. });
                let mut entry = ActiveOpenvpn { info: info.clone(), process, local_pin: material.pin, cleanup_pending: false, interface_pending: false };
                let configured = match entry.process.wait_for_interface(INTERFACE_TIMEOUT).await {
                    Ok(()) => configure_link(&interface, info.local_address, info.mtu).await,
                    Err(error) if ip_dialer && error.kind() == io::ErrorKind::TimedOut => {
                        // The device may only appear after the pinned TLS handshake.
                        entry.interface_pending = true;
                        return Ok(entry);
                    }
                    Err(error) => Err(error.to_string()),
                };
                if let Err(error) = configured {
                    entry.cleanup_pending = true;
                    return match entry.process.stop().await {
                        Ok(()) => Err(error),
                        Err(rollback) => {
                            let message = format!("{error}; rollback: {rollback}");
                            active.insert(info.tunnel_id, entry);
                            Err(message)
                        }
                    };
                }
                Ok(entry)
            }.await;
            match result {
                Ok(entry) => { active.insert(info.tunnel_id, entry); }
                Err(error) => errors.push(format!("OpenVPN {}: {error}", info.tunnel_id)),
            }
        }
        (if errors.is_empty() { Ok(()) } else { Err(errors.join("; ")) }, assignments_released)
    }
}

#[cfg(test)]
#[path = "openvpn_test.rs"]
mod tests;
