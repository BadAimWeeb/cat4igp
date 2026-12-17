mod admin;
mod control_endpoints;
mod enrollment_bundle;
mod tunnel;
mod wireguard_ipv4;
mod mesh_l2tp;
mod mesh_openvpn;
mod openvpn;
mod refresh;

#[cfg(test)]
extern crate rand08 as rand;

// Compile the shipped client paths for control protocol tests.
#[cfg(test)]
#[path = "../../client/src/config/server.rs"]
mod client_config;
#[cfg(test)]
#[path = "../../client/src/daemon/control.rs"]
pub(crate) mod client_control;
#[cfg(test)]
mod config {
    pub use crate::client_config::ServerConfig;
}
#[cfg(test)]
mod daemon {
    pub(crate) use crate::client_control as control;
}
pub mod db;
pub mod models;
pub mod router;
pub mod schema;

use diesel::Connection;
use dotenvy::dotenv;
use futures_util::StreamExt;
use libp2p::{
    StreamProtocol,
    core::{Transport, upgrade::Version},
    gossipsub, identity, noise,
    pnet::{PnetConfig, PreSharedKey},
    request_response::{self, json},
    swarm::{Config as SwarmConfig, NetworkBehaviour, Swarm},
    tcp, yamux,
};
use std::env;
use std::{collections::VecDeque, sync::{Arc, Mutex}, time::Instant};

fn refresh_snapshot_supported(snapshot: &cat4igp_shared::control::TopologySnapshot, features: cat4igp_shared::control::FeatureSupport) -> bool {
    use cat4igp_shared::control::{OpenvpnTransport, RefreshMode};
    (snapshot.openvpn_tunnels.is_empty() || features.openvpn_fingerprint().is_some())
        && (features.openvpn_dns || !snapshot.openvpn_tunnels.iter().any(|t| matches!(&t.transport, OpenvpnTransport::DnsDialer { .. })))
        && snapshot.tunnels.iter().all(|t| {
            (t.refresh_mode != RefreshMode::Proxy || features.refresh_proxy)
                && (t.refresh_mode != RefreshMode::DualLink && t.refresh.active_generation == 0 && t.refresh.pending.is_none() || features.refresh_dual_link)
        })
}

const CONTROL_PROTOCOL: &str = "/cat4igp/control/1";

const DATABASE_QUEUE_CAPACITY: usize = 32;
#[derive(Clone)]
pub(crate) struct DatabaseSender {
    sender: tokio::sync::mpsc::Sender<DatabaseJob>,
    queue: Arc<Mutex<DatabaseQueue>>,
}

struct DatabaseReceiver {
    receiver: tokio::sync::mpsc::Receiver<DatabaseJob>,
    queue: Arc<Mutex<DatabaseQueue>>,
}

#[derive(Default)]
struct DatabaseQueue {
    pending: VecDeque<Instant>,
    active: Option<Instant>,
    accepted: u64,
    finished: u64,
    rejected_full: u64,
    rejected_closed: u64,
    max_queue_wait_ms: u128,
}

#[derive(serde::Serialize)]
struct DatabaseQueueSnapshot {
    queue_depth: usize,
    queue_capacity: usize,
    oldest_queued_ms: Option<u128>,
    active_job_ms: Option<u128>,
    jobs_accepted: u64,
    jobs_finished: u64,
    rejected_full: u64,
    rejected_closed: u64,
    max_queue_wait_ms: u128,
}

fn database_channel(capacity: usize) -> (DatabaseSender, DatabaseReceiver) {
    let (sender, receiver) = tokio::sync::mpsc::channel(capacity);
    let queue = Arc::new(Mutex::new(DatabaseQueue {
        pending: VecDeque::with_capacity(capacity),
        ..DatabaseQueue::default()
    }));
    (DatabaseSender { sender, queue: queue.clone() }, DatabaseReceiver { receiver, queue })
}

impl DatabaseSender {
    fn try_send(&self, job: DatabaseJob) -> Result<(), tokio::sync::mpsc::error::TrySendError<DatabaseJob>> {
        use tokio::sync::mpsc::error::TrySendError;

        // Serialize admission and the worker's dequeue accounting. A job remains
        // waiting until the worker starts it, even if recv freed its channel slot.
        let mut queue = self.queue.lock().unwrap();
        if self.sender.is_closed() {
            queue.rejected_closed += 1;
            return Err(TrySendError::Closed(job));
        }
        if queue.pending.len() == self.sender.max_capacity() {
            queue.rejected_full += 1;
            return Err(TrySendError::Full(job));
        }
        let now = Instant::now();
        match self.sender.try_send(job) {
            Ok(()) => {
                queue.pending.push_back(now);
                queue.accepted += 1;
                Ok(())
            }
            Err(error) => {
                match &error {
                    TrySendError::Full(_) => queue.rejected_full += 1,
                    TrySendError::Closed(_) => queue.rejected_closed += 1,
                }
                Err(error)
            }
        }
    }

    fn snapshot(&self) -> DatabaseQueueSnapshot {
        let queue = self.queue.lock().unwrap();
        let now = Instant::now();
        let closed = self.sender.is_closed();
        DatabaseQueueSnapshot {
            queue_depth: if closed { 0 } else { queue.pending.len() },
            queue_capacity: self.sender.max_capacity(),
            oldest_queued_ms: if closed { None } else { queue.pending.front().map(|at| now.duration_since(*at).as_millis()) },
            active_job_ms: queue.active.map(|at| now.duration_since(at).as_millis()),
            jobs_accepted: queue.accepted,
            jobs_finished: queue.finished,
            rejected_full: queue.rejected_full,
            rejected_closed: queue.rejected_closed,
            max_queue_wait_ms: queue.max_queue_wait_ms,
        }
    }
}

struct ActiveDatabaseJob<'a>(&'a Mutex<DatabaseQueue>);

impl Drop for ActiveDatabaseJob<'_> {
    fn drop(&mut self) {
        let mut queue = self.0.lock().unwrap();
        queue.active = None;
        if !std::thread::panicking() {
            queue.finished += 1;
        }
    }
}

impl DatabaseReceiver {
    fn start_job(&self) -> ActiveDatabaseJob<'_> {
        let mut queue = self.queue.lock().unwrap();
        let enqueued = queue.pending.pop_front().expect("untracked database job");
        let now = Instant::now();
        queue.max_queue_wait_ms = queue.max_queue_wait_ms.max(now.duration_since(enqueued).as_millis());
        queue.active = Some(now);
        ActiveDatabaseJob(&self.queue)
    }

    fn blocking_recv(&mut self) -> Option<(DatabaseJob, ActiveDatabaseJob<'_>)> {
        let job = self.receiver.blocking_recv()?;
        Some((job, self.start_job()))
    }

    #[cfg(test)]
    async fn recv(&mut self) -> Option<DatabaseJob> {
        let job = self.receiver.recv().await?;
        drop(self.start_job());
        Some(job)
    }
}

pub(crate) enum DatabaseJob {
    Admin {
        operation: admin::Operation,
        reply: tokio::sync::oneshot::Sender<Result<serde_json::Value, String>>,
    },
    Control(
        libp2p::PeerId,
        cat4igp_shared::control::ControlRequest,
        request_response::ResponseChannel<cat4igp_shared::control::ControlResponse>,
    ),
    Invite {
        request_id: String,
        expires_at: Option<chrono::NaiveDateTime>,
        max_uses: Option<i32>,
        join_mesh: Option<i32>,
        group: Option<cat4igp_shared::rest::operator::MeshGroup>,
        reply: tokio::sync::oneshot::Sender<Result<Result<String, String>, diesel::result::Error>>,
    },
    EnrollmentBundle {
        invitation_code: String,
        endpoints: Vec<String>,
        reply: tokio::sync::oneshot::Sender<Result<cat4igp_shared::control::EnrollmentBundle, EnrollmentBundleError>>,
    },
    Readiness(tokio::sync::watch::Sender<Option<bool>>),
}

pub(crate) enum EnrollmentBundleError {
    InactiveInvitation,
    InvalidEndpoints(String),
    Unavailable,
}

type ControlCompletion = (
    libp2p::PeerId,
    request_response::ResponseChannel<cat4igp_shared::control::ControlResponse>,
    cat4igp_shared::control::ControlResponse,
    Vec<(i32, Vec<u8>)>,
);

#[derive(NetworkBehaviour)]
struct ControlBehaviour {
    request_response: json::Behaviour<
        cat4igp_shared::control::ControlRequest,
        cat4igp_shared::control::ControlResponse,
    >,
    gossipsub: gossipsub::Behaviour,
}

fn gossipsub(keypair: &identity::Keypair) -> Result<gossipsub::Behaviour, String> {
    gossipsub::Behaviour::new(
        gossipsub::MessageAuthenticity::Signed(keypair.clone()),
        gossipsub::ConfigBuilder::default()
            .protocol_id_prefix("/cat4igp/topology/1")
            .max_transmit_size(64 * 1024)
            .build()
            .map_err(|error| error.to_string())?,
    )
    .map_err(|error| error.to_string())
}

fn control_response(
    conn: &mut diesel::SqliteConnection,
    peer_id: &libp2p::PeerId,
    controller_signing_key: &str,
    controller_keypair: &identity::Keypair,
    network_id: &str,
    request: cat4igp_shared::control::ControlRequest,
) -> (
    cat4igp_shared::control::ControlResponse,
    Vec<cat4igp_shared::control::TopologySnapshot>,
) {
    if let cat4igp_shared::control::ControlRequest::Enroll(request) = request {
        if request.client_peer_id != peer_id.to_string()
            || request.request_id.len() > 256
            || request.client_encryption_key.len() != 64
            || request.node_name.len() > 256
            || request.invitation_code.is_empty()
            || request.invitation_code.len() > 256
            || request.wireguard_public_key.len() > 256
            || request.client_signing_key.len() > 1024
            || request.node_name.is_empty()
            || request.wireguard_public_key.is_empty()
            || request.client_signing_key.is_empty()
            || request.client_encryption_key.is_empty()
            || cat4igp_shared::control::validate_encryption_public_key(&request.client_encryption_key).is_err()
        {
            return (
                cat4igp_shared::control::ControlResponse::Rejected(
                    "invalid enrollment request".to_string(),
                ),
                Vec::new(),
            );
        }
        match hex_decode(&request.client_signing_key).and_then(|encoded| {
            identity::PublicKey::try_decode_protobuf(&encoded)
                .map_err(|_| "invalid client signing key".to_string())
        }) {
            Ok(key) if key.to_peer_id() == *peer_id => (),
            _ => {
                return (
                    cat4igp_shared::control::ControlResponse::Rejected(
                        "client signing key does not match transport identity".to_string(),
                    ),
                    Vec::new(),
                );
            }
        };
        let controller_encryption_key = match control_encryption_public_key(conn) {
            Ok(key) => key,
            Err(error) => {
                return (
                    cat4igp_shared::control::ControlResponse::Rejected(format!(
                        "controller encryption identity unavailable: {error}"
                    )),
                    Vec::new(),
                );
            }
        };
        use diesel::prelude::*;
        // ponytail: local serialized submission only; replace with committed leader allocation before HA.
        let node_id = crate::db::next_management_id(conn, "node").expect("node IDs exhausted");
        let command = crate::db::EnrollmentCommand {
            allocation: crate::db::prepare_enrollment_allocation(conn, &request.invitation_code)
                .expect("cannot allocate enrollment tunnels"),
            request,
            node_id,
            auth_key: uuid::Uuid::new_v4().to_string(),
            applied_at: chrono::Utc::now().naive_utc(),
            response: cat4igp_shared::control::EnrollmentResponse {
                node_id,
                topology_revision: 0,
                network_id: network_id.to_string(),
                controller_signing_key: controller_signing_key.to_string(),
                controller_encryption_key,
            },
        };
        return crate::db::apply_enrollment(conn, &command)
            .unwrap_or_else(|error| panic!("enrollment application storage failure: {error}"));
    }

    let identity = match crate::db::control_identity_for_peer(conn, &peer_id.to_string()) {
        Ok(identity) => identity,
        Err(_) => {
            return (
                cat4igp_shared::control::ControlResponse::Rejected(
                    "unknown control identity".to_string(),
                ),
                Vec::new(),
            );
        }
    };
    match request {
        cat4igp_shared::control::ControlRequest::Features(mut report) => {
            if report.features.openvpn_fingerprint().is_none() {
                report.features.openvpn = None;
                report.features.openvpn_dns = false;
                report.features.openvpn_reachability = None;
                report.openvpn_listener_ports = None;
            }
            report.client_version = report.client_version.filter(|version| {
                !version.is_empty() && version.len() <= 128 && version.bytes().all(|c| c.is_ascii_alphanumeric() || b".+-".contains(&c))
            });
            if let Some(ports) = &mut report.openvpn_listener_ports {
                ports.unavailable.retain(|&port| port != 0);
                ports.unavailable.sort_unstable();
                ports.unavailable.dedup();
                for offers in [&mut ports.ipv4, &mut ports.ipv6] {
                    offers.retain(|port| *port != 0 && ports.unavailable.binary_search(port).is_err());
                    offers.sort_unstable();
                    offers.dedup();
                    offers.truncate(cat4igp_shared::control::OPENVPN_LISTENER_PORT_LIMIT);
                }
                for (mappings, ipv6) in [(&mut ports.tcp_ipv4, false), (&mut ports.tcp_ipv6, true)] {
                    mappings.retain(|mapping| crate::mesh_openvpn::valid_mapping(*mapping, ipv6)
                        && ports.unavailable.binary_search(&mapping.local_port).is_err());
                    mappings.sort_unstable_by_key(|c| (c.local_port, c.endpoint));
                    mappings.dedup_by_key(|c| c.local_port);
                    mappings.truncate(cat4igp_shared::control::OPENVPN_STUN_CANDIDATE_LIMIT);
                }
                ports.failed_tcp_endpoints.retain(|f| f.tunnel_id > 0 && f.endpoint.port() != 0);
                ports.failed_tcp_endpoints.truncate(cat4igp_shared::control::OPENVPN_LISTENER_PORT_LIMIT);
            }
            crate::mesh_openvpn::sanitize(&mut report.features);
            match conn.transaction::<_, diesel::result::Error, _>(|conn| {
                let applied_at = chrono::Utc::now().naive_utc();
                if let Some(ports) = &mut report.openvpn_listener_ports {
                    crate::mesh_openvpn::record_tcp_failures(conn, identity.node_id, &std::mem::take(&mut ports.failed_tcp_endpoints), applied_at.and_utc().timestamp())?;
                }
                let port_decline_changed = crate::db::feature_support(conn, identity.node_id)?
                    .is_some_and(|features| features.wireguard_extended_answers) != report.features.wireguard_extended_answers;
                crate::db::save_client_report(conn, identity.node_id, &report)?;
                let mut snapshots = Vec::new();
                let node = Some(identity.node_id);
                let mut changed = crate::mesh_l2tp::reconcile(conn, node)?;
                changed.extend(crate::mesh_openvpn::reconcile(conn, node, applied_at)?);
                if port_decline_changed { changed.insert(identity.node_id); }
                for node in changed {
                    let revision = crate::db::bump_control_revision_at(conn, node, applied_at)?;
                    snapshots.push(crate::db::topology_snapshot(conn, node, revision)?);
                }
                Ok(snapshots)
            }) {
                Ok(snapshots) => {
                    use cat4igp_shared::control::{ControlResponse, ControllerFeatures, FeatureSupport};
                    (ControlResponse::Features(ControllerFeatures::new(FeatureSupport::server(), env!("CARGO_PKG_VERSION"))), snapshots)
                }
                Err(error) => (cat4igp_shared::control::ControlResponse::Rejected(error.to_string()), Vec::new()),
            }
        }
        cat4igp_shared::control::ControlRequest::Snapshot => {
            let response = (|| {
                use diesel::prelude::*;
                use crate::schema::nodes::dsl::*;
                diesel::update(nodes.find(identity.node_id))
                    .set(last_seen.eq(chrono::Utc::now().naive_utc())).execute(conn)?;
                if crate::db::feature_support(conn, identity.node_id)?.is_none() {
                    return Err(diesel::result::Error::DeserializationError(Box::new(std::io::Error::other("client feature support unknown"))));
                }
                let snapshot = crate::db::topology_snapshot(
                    conn,
                    identity.node_id,
                    identity.topology_revision,
                )?;
                let features = crate::db::feature_support(conn, identity.node_id)?.unwrap_or_default();
                if !refresh_snapshot_supported(&snapshot, features) {
                    return Err(diesel::result::Error::DeserializationError(Box::new(std::io::Error::other("client lacks required tunnel capability"))));
                }
                let encryption_key =
                    crate::db::control_identity_for_node(conn, identity.node_id)?.encryption_key;
                let now = chrono::Utc::now().timestamp_millis();
                cat4igp_shared::control::seal_topology_snapshot(
                    controller_keypair,
                    &encryption_key,
                    cat4igp_shared::control::MessageMeta {
                        message_id: uuid::Uuid::new_v4().simple().to_string(),
                        network_id: network_id.to_string(),
                        recipient_node_id: identity.node_id,
                        issued_at_ms: now,
                        expires_at_ms: now + 60_000,
                        topology_revision: identity.topology_revision,
                    },
                    &snapshot,
                )
                .map(cat4igp_shared::control::ControlResponse::SnapshotEnvelope)
                .map_err(|error| {
                    diesel::result::Error::DeserializationError(Box::new(std::io::Error::other(
                        error,
                    )))
                })
            })();
            (
                response.unwrap_or_else(|error| {
                    cat4igp_shared::control::ControlResponse::Rejected(error.to_string())
                }),
                Vec::new(),
            )
        }
        cat4igp_shared::control::ControlRequest::WireguardStats(stats) => {
            use cat4igp_shared::control::{ControlResponse, WIREGUARD_STATS_BATCH};
            if stats.len() > WIREGUARD_STATS_BATCH {
                return (ControlResponse::Rejected("too many WireGuard samples".into()), Vec::new());
            }
            let response = match crate::db::record_wireguard_stats(conn, identity.node_id, &stats) {
                Ok(()) => ControlResponse::Accepted,
                Err(error) => ControlResponse::Rejected(error.to_string()),
            };
            (response, Vec::new())
        }
        cat4igp_shared::control::ControlRequest::TunnelAnswerEnvelope(envelope) => {
            let answer = match control_encryption_private_key(conn).and_then(|private_key| {
                cat4igp_shared::control::open_tunnel_answer(
                    &identity.signing_key,
                    &private_key,
                    network_id,
                    identity.node_id,
                    chrono::Utc::now().timestamp_millis(),
                    &envelope,
                )
                .map_err(str::to_string)
            }) {
                Ok(answer) => answer,
                Err(error) => {
                    return (
                        cat4igp_shared::control::ControlResponse::Rejected(error),
                        Vec::new(),
                    );
                }
            };
            let command = crate::db::AnswerCommand {
                node_id: identity.node_id,
                request_id: envelope.meta.message_id,
                answer,
                applied_at: chrono::Utc::now().naive_utc(),
            };
            match crate::db::apply_answer(conn, &command) {
                Ok(crate::db::AnswerOutcome::Accepted(recipients)) => {
                    let snapshots = recipients
                        .into_iter()
                        .flat_map(|(a, b)| [Some(a), (a != b).then_some(b)])
                        .flatten()
                        .filter_map(|node_id| {
                            let revision = crate::db::control_identity_for_node(conn, node_id).ok()?.topology_revision;
                            crate::db::topology_snapshot(conn, node_id, revision).ok()
                        })
                        .collect();
                    (cat4igp_shared::control::ControlResponse::Accepted, snapshots)
                }
                Ok(crate::db::AnswerOutcome::Rejected(reason)) => (
                    cat4igp_shared::control::ControlResponse::Rejected(reason),
                    Vec::new(),
                ),
                Err(error) => panic!("answer application storage failure: {error}"),
            }
        }
        cat4igp_shared::control::ControlRequest::Enroll(_) => unreachable!(),
    }
}

fn hex_decode(value: &str) -> Result<Vec<u8>, String> {
    if !value.len().is_multiple_of(2) || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("CONTROL_PRIVATE_KEY must be hexadecimal".to_string());
    }
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn control_keypair() -> Result<identity::Keypair, String> {
    let mut conn = crate::db::establish_connection();
    let candidate = identity::Keypair::generate_ed25519();
    crate::db::apply_initialization(
        &mut conn,
        &crate::db::InitializeCommand {
            signing_private_key: hex_encode(
                &candidate
                    .to_protobuf_encoding()
                    .map_err(|_| "failed to encode controller identity")?,
            ),
            encryption_private_key: hex_encode(
                &x25519_dalek::StaticSecret::random_from_rng(rand08::rngs::OsRng).to_bytes(),
            ),
            network_id: uuid::Uuid::new_v4().to_string(),
            applied_at: chrono::Utc::now().naive_utc(),
        },
    )
    .map_err(|e| e.to_string())?;
    let encoded = match crate::db::get_setting(&mut conn, "control_private_key") {
        Ok(encoded) => encoded,
        Err(error) => return Err(error.to_string()),
    };
    identity::Keypair::from_protobuf_encoding(&hex_decode(&encoded)?)
        .map_err(|_| "stored controller identity is invalid".to_string())
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn control_network_id() -> Result<String, String> {
    let mut conn = crate::db::establish_connection();
    match crate::db::get_setting(&mut conn, "control_network_id") {
        Ok(value) if !value.is_empty() => Ok(value),
        Ok(_) => Err("stored control network id is empty".to_string()),
        Err(error) => Err(error.to_string()),
    }
}

fn control_encryption_public_key(conn: &mut diesel::SqliteConnection) -> Result<String, String> {
    let private = control_encryption_private_key(conn)?;
    let private: [u8; 32] = hex_decode(&private)?
        .try_into()
        .map_err(|_| "stored controller encryption identity is invalid")?;
    Ok(hex_encode(
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(private)).as_bytes(),
    ))
}

fn control_encryption_private_key(conn: &mut diesel::SqliteConnection) -> Result<String, String> {
    crate::db::get_setting(conn, "control_encryption_private_key").map_err(|error| error.to_string())
}

async fn run_control_plane(
    jobs: DatabaseSender,
    work: DatabaseReceiver,
    conn: diesel::SqliteConnection,
    control_listening: tokio::sync::watch::Sender<bool>,
    inventory_events: tokio::sync::watch::Sender<()>,
    advertised_endpoints: tokio::sync::watch::Sender<Vec<String>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let listen_address = env::var("CONTROL_BIND_MULTIADDR")?;
    let keypair = control_keypair()?;
    let mut announcements = control_endpoints::Announcements::from_env(keypair.public().to_peer_id())?;
    let network_id = control_network_id()?;
    let private_network_key_text = env::var("CONTROL_PRIVATE_NETWORK_KEY")
        .map_err(|_| "CONTROL_PRIVATE_NETWORK_KEY must contain a libp2p PSK key file")?;
    let private_network_key: PreSharedKey = private_network_key_text.parse()
        .map_err(|_| "CONTROL_PRIVATE_NETWORK_KEY is invalid")?;
    eprintln!(
        "[control] controller peer id: {}",
        keypair.public().to_peer_id()
    );
    let transport = tcp::tokio::Transport::new(tcp::Config::default())
        .and_then(move |socket, _| PnetConfig::new(private_network_key).handshake(socket))
        .upgrade(Version::V1)
        .authenticate(noise::Config::new(&keypair)?)
        .multiplex(yamux::Config::default())
        .boxed();
    let mut swarm = Swarm::new(
        transport,
        ControlBehaviour {
            request_response: json::Behaviour::new(
                [(
                    StreamProtocol::new(CONTROL_PROTOCOL),
                    request_response::ProtocolSupport::Full,
                )],
                request_response::Config::default(),
            ),
            gossipsub: gossipsub(&keypair)?,
        },
        keypair.public().to_peer_id(),
        SwarmConfig::with_tokio_executor().with_idle_connection_timeout(std::time::Duration::from_secs(60)),
    );
    swarm.listen_on(listen_address.parse()?)?;
    let (endpoints, addresses) = announcements.initial();
    for address in addresses { swarm.add_external_address(address.clone()); }
    advertised_endpoints.send_replace(endpoints.to_vec());
    let endpoint_events = inventory_events.clone();
    let mut listen_addresses = std::collections::HashSet::new();

    // Bound the serialized local SQL queue to 32 waiting, 1 active and 32 completed jobs.
    let (completed, mut results) = tokio::sync::mpsc::channel(DATABASE_QUEUE_CAPACITY);
    let worker_key = keypair.clone();
    let worker_network = network_id.clone();
    let mut worker = tokio::task::spawn_blocking(move || {
        database_worker(
            conn,
            work,
            completed,
            worker_key,
            worker_network,
            private_network_key_text,
            inventory_events,
        );
    });
    loop {
        tokio::select! {
        stopped = &mut worker => return Err(format!("control database worker stopped: {stopped:?}").into()),
        Some((peer, channel, response, pushes)) = results.recv() => {
            if swarm.behaviour_mut().request_response.send_response(channel, response).is_err() {
                eprintln!("[control] failed to respond to {peer}");
            }
            for (node_id, payload) in pushes {
                let topic = gossipsub::Sha256Topic::new(cat4igp_shared::control::topology_topic(&network_id, node_id));
                if let Err(error) = swarm.behaviour_mut().gossipsub.publish(topic, payload) {
                    eprintln!("[control] failed to publish topology for {node_id}: {error}");
                }
            }
        }
        event = swarm.select_next_some() => match event {
            libp2p::swarm::SwarmEvent::NewListenAddr { address, .. } => {
                eprintln!("[control] listening on {address}");
                listen_addresses.insert(address.clone());
                control_listening.send_replace(true);
                if let Some(endpoints) = announcements.update_listener(&address, true) {
                    swarm.add_external_address(address);
                    advertised_endpoints.send_replace(endpoints);
                    endpoint_events.send_replace(());
                }
            }
            libp2p::swarm::SwarmEvent::ExpiredListenAddr { address, .. } => {
                listen_addresses.remove(&address);
                control_listening.send_replace(!listen_addresses.is_empty());
                if let Some(endpoints) = announcements.update_listener(&address, false) {
                    swarm.remove_external_address(&address);
                    advertised_endpoints.send_replace(endpoints);
                    endpoint_events.send_replace(());
                }
            }
            libp2p::swarm::SwarmEvent::ListenerClosed { .. } => {
                // There is only one configured listener.
                listen_addresses.clear();
                control_listening.send_replace(false);
            }
            libp2p::swarm::SwarmEvent::Behaviour(ControlBehaviourEvent::RequestResponse(
                request_response::Event::Message {
                    peer,
                    message:
                        request_response::Message::Request {
                            request, channel, ..
                        },
                    ..
                },
            )) => {
                // Never await queue capacity here: network polling must continue during DB work.
                if let Err(error) = jobs.try_send(DatabaseJob::Control(peer, request, channel)) {
                    let DatabaseJob::Control(_, _, channel) = error.into_inner() else { unreachable!() };
                    let _ = swarm.behaviour_mut().request_response.send_response(channel,
                        cat4igp_shared::control::ControlResponse::Rejected("control service busy; retry the same request".into()));
                }
            }
            _ => {}
        }
        }
    }
}

fn inventory_change_count(conn: &mut diesel::SqliteConnection) -> i64 {
    use diesel::prelude::*;
    diesel::select(diesel::dsl::sql::<diesel::sql_types::BigInt>("total_changes()"))
        .get_result::<i64>(conn).expect("SQLite total_changes() must be available")
}

fn database_worker(
    mut conn: diesel::SqliteConnection,
    mut work: DatabaseReceiver,
    completed: tokio::sync::mpsc::Sender<ControlCompletion>,
    worker_key: identity::Keypair,
    worker_network: String,
    private_network_key: String,
    inventory_events: tokio::sync::watch::Sender<()>,
) -> diesel::SqliteConnection {
    while let Some((job, active)) = work.blocking_recv() {
        let (peer, request, channel) = match job {
            DatabaseJob::Readiness(reply) => {
                use diesel::prelude::*;
                use crate::schema::node_control_identities::dsl::*;
                // Access real controller state, not a constant expression or a second connection.
                let readable = node_control_identities.select(node_id).first::<i32>(&mut conn).optional().is_ok();
                drop(active);
                reply.send_replace(Some(readable));
                continue;
            }
            DatabaseJob::Admin { operation, reply } => {
                let changes_inventory = matches!(operation, admin::Operation::Mutate(_) | admin::Operation::RevokeSession(_));
                let result = match operation {
                    admin::Operation::Mutate(command) => admin::apply(&mut conn, &command)
                        .map_err(|_| "unavailable; outcome may be unknown".to_string())
                        .and_then(|result| result)
                        .and_then(|value| {
                            serde_json::from_str(value.as_deref().unwrap_or("null"))
                                .map_err(|_| "unavailable".into())
                        }),
                    admin::Operation::RevokeSession(id) => admin::revoke_session(&mut conn, &id)
                        .map(|_| serde_json::Value::Null).map_err(|_| "unavailable".into()),
                    operation @ (admin::Operation::Inventory | admin::Operation::Status) =>
                        admin::local_inventory(&mut conn, operation).map_err(|_| "unavailable".into()),
                    operation => {
                        admin::read(&mut conn, operation).map_err(|_| "unavailable".into())
                    }
                };
                if changes_inventory && result.is_ok() { inventory_events.send_replace(()); }
                let _ = reply.send(result);
                continue;
            }
            DatabaseJob::EnrollmentBundle { invitation_code, endpoints, reply } => {
                let result = match conn.transaction(|conn| enrollment_bundle::invitation_is_live(conn, &invitation_code)) {
                    Ok(true) => enrollment_bundle::build(&endpoints, &worker_key.public(),
                        &worker_network, &private_network_key, invitation_code)
                        .map_err(EnrollmentBundleError::InvalidEndpoints),
                    Ok(false) => Err(EnrollmentBundleError::InactiveInvitation),
                    Err(_) => Err(EnrollmentBundleError::Unavailable),
                };
                let _ = reply.send(result);
                continue;
            }
            DatabaseJob::Control(peer, request, channel) => (peer, request, channel),
            DatabaseJob::Invite {
                request_id,
                expires_at,
                max_uses,
                join_mesh,
                group,
                reply,
            } => {
                // A disconnected caller must not cancel a potentially committed write.
                let result = (|| {
                    use diesel::prelude::*;
                    let last = crate::schema::invites::table
                        .select(diesel::dsl::max(crate::schema::invites::id))
                        .first::<Option<i32>>(&mut conn)?
                        .unwrap_or(0);
                    let id = last
                        .checked_add(1)
                        .ok_or(diesel::result::Error::RollbackTransaction)?;
                    crate::db::apply_invite(
                        &mut conn,
                        &crate::db::InviteCommand {
                            request_id,
                            id,
                            code: uuid::Uuid::new_v4().to_string(),
                            expires_at,
                            max_uses,
                            join_mesh,
                            group,
                            applied_at: chrono::Utc::now().naive_utc(),
                        },
                    )
                })();
                if matches!(&result, Ok(Ok(_))) { inventory_events.send_replace(()); }
                let _ = reply.send(result);
                continue;
            }
        };
        let previous_changes = inventory_change_count(&mut conn);
        let (response, snapshots) = control_response(
            &mut conn,
            &peer,
            &hex_encode(&worker_key.public().encode_protobuf()),
            &worker_key,
            &worker_network,
            request,
        );
        if inventory_change_count(&mut conn) != previous_changes { inventory_events.send_replace(()); }
        let mut pushes = Vec::new();
        for snapshot in snapshots {
            if !matches!(crate::db::feature_support(&mut conn, snapshot.node_id), Ok(Some(features)) if refresh_snapshot_supported(&snapshot, features)) {
                continue;
            }
            let identity = crate::db::control_identity_for_node(&mut conn, snapshot.node_id)
                .expect("cannot read committed topology recipient");
            let now = chrono::Utc::now().timestamp_millis();
            let envelope = cat4igp_shared::control::seal_topology_snapshot(
                &worker_key,
                &identity.encryption_key,
                cat4igp_shared::control::MessageMeta {
                    message_id: uuid::Uuid::new_v4().simple().to_string(),
                    network_id: worker_network.clone(),
                    recipient_node_id: snapshot.node_id,
                    issued_at_ms: now,
                    expires_at_ms: now + 60_000,
                    topology_revision: snapshot.revision,
                },
                &snapshot,
            )
            .expect("cannot seal committed topology");
            pushes.push((
                snapshot.node_id,
                serde_json::to_vec(&envelope).expect("cannot serialize topology"),
            ));
        }
        if completed
            .blocking_send((peer, channel, response, pushes))
            .is_err()
        {
            break;
        }
    }
    conn
}

#[tokio::main]
async fn main() -> Result<(), String> {
    dotenv().ok();
    tracing_subscriber::fmt::init();
    let args: Vec<_> = env::args_os().skip(1).collect();
    if let [command, endpoints @ ..] = args.as_slice() {
        if command == "enrollment-bundle" {
            return enrollment_bundle::run(endpoints);
        }
    }
    let manual = match args.as_slice() {
        [] => false,
        [command] if command == "migrate" => true,
        _ => return Err("usage: cat4igp-server [migrate | enrollment-bundle HOST:PORT ...]".into()),
    };
    let apply = if manual {
        true
    } else {
        match env::var("AUTO_MIGRATE") {
            Err(env::VarError::NotPresent) => true,
            Ok(value) if value == "true" => true,
            Ok(value) if value == "false" => false,
            _ => return Err("AUTO_MIGRATE must be true or false".into()),
        }
    };
    let database_url =
        env::var("DATABASE_URL").map_err(|_| "DATABASE_URL must be set".to_string())?;
    if env::var_os("CLUSTER_CONFIG_FILE").is_some() {
        return Err("CLUSTER_CONFIG_FILE is no longer supported".into());
    }
    // ponytail: filesystem paths only for offline inspection; add safe URI handling before supporting URI migrations.
    if database_url != ":memory:" {
        db::preflight_raft_database(&database_url)?;
    }
    let mut conn = diesel::SqliteConnection::establish(&database_url)
        .map_err(|e| format!("Cannot open database: {e}"))?;
    db::configure_connection(&mut conn).map_err(|e| format!("Cannot configure database: {e}"))?;
    db::migrate(&mut conn, apply).map_err(|e| format!("Database migration failed: {e}"))?;
    wireguard_ipv4::backfill(&mut conn).map_err(|e| format!("WireGuard address backfill failed: {e}"))?;
    if manual {
        return Ok(());
    }
    let (jobs, work) = database_channel(DATABASE_QUEUE_CAPACITY);
    let (control_listening, listening) = tokio::sync::watch::channel(false);
    let (changes, inventory_events) = tokio::sync::watch::channel(());
    let (advertised_endpoints, enrollment_endpoints) = tokio::sync::watch::channel(Vec::new());
    let control_jobs = jobs.clone();
    let mut control = tokio::spawn(async move {
        run_control_plane(control_jobs, work, conn, control_listening, changes, advertised_endpoints)
            .await
            .map_err(|e| e.to_string())
    });
    let app = match router::make_router(jobs, listening, inventory_events, enrollment_endpoints).await {
        Ok(app) => app,
        Err(error) => {
            control.abort();
            return Err(error.to_string());
        }
    };
    let listener = tokio::net::TcpListener::bind(
        env::var("BIND_HOST_PORT").expect("BIND_HOST_PORT must be set"),
    )
    .await
    .unwrap();
    tokio::select! {
        result = axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>()) => result.unwrap(),
        result = &mut control => return Err(format!("control plane stopped: {result:?}")),
    }
    Ok(())
}


#[cfg(test)]
#[path = "main_test.rs"]
mod submission_tests;
