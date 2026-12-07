//! Control-only peers for server/tests/mesh_mtu_workload.py; no tunnel devices needed.
#![allow(dead_code)] // The included client modules implement more than this workload uses.

#[path = "../../client/src/config/server.rs"]
mod config;
#[path = "../../client/src/daemon/control.rs"]
mod wire;
extern crate rand08 as rand;

use cat4igp_shared::control::{ClientReport, ControlRequest, ControlResponse, FeatureSupport,
    TopologySnapshot, WireguardStats, open_topology_snapshot};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::{BTreeMap, HashMap}, io::{BufRead, Write}, path::PathBuf,
    sync::{Arc, atomic::{AtomicBool, Ordering}}, time::{Duration, Instant, SystemTime, UNIX_EPOCH}};
use tokio::{sync::{Mutex, mpsc}, task::JoinSet};
use wire::ControlPlane;

#[derive(Deserialize)]
struct Setup {
    address: String,
    invite: String,
    observer_invite: String,
    psk: String,
    nodes: usize,
}

#[derive(Deserialize)]
struct PeerPlan {
    node: i32,
    heartbeat_tunnel: i32,
    revision: i64,
    tunnels: BTreeMap<i32, (i32, std::net::Ipv4Addr)>, // tunnel id -> (MTU, local address)
}

struct Peer {
    config: config::ServerConfig,
    plane: ControlPlane,
}

fn epoch_us() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros().try_into().unwrap()
}

fn line(value: Value) {
    let mut output = std::io::stdout().lock();
    writeln!(output, "{value}").unwrap();
    output.flush().unwrap();
}

fn input<T: serde::de::DeserializeOwned>() -> T {
    let value = std::io::stdin().lock().lines().next().unwrap().unwrap();
    serde_json::from_str(&value).unwrap()
}

impl Peer {
    async fn enroll(setup: &Setup, index: usize) -> Self {
        let invite = if index == setup.nodes { &setup.observer_invite } else { &setup.invite };
        let mut config = config::ServerConfig::new(setup.address.clone(), invite.clone());
        config.control_private_network_key = Some(setup.psk.clone());
        config.ensure_wireguard_keypair().unwrap();
        assert!(matches!(wire::enroll(&mut config, std::slice::from_ref(&setup.address),
            format!("workload-{index:03}")).await.unwrap(), ControlResponse::Enrolled(_)));
        let (updates, mut drain) = mpsc::channel(16);
        tokio::spawn(async move { while drain.recv().await.is_some() {} });
        let plane = wire::start(config.clone(), updates, Arc::new(Mutex::new(Some(config.clone())))).unwrap();
        let report = ClientReport {
            features: FeatureSupport { wireguard: true, wireguard_stats: true, ..Default::default() },
            client_version: Some(env!("CARGO_PKG_VERSION").into()),
            ..Default::default()
        };
        assert!(matches!(plane.request(ControlRequest::Features(report)).await.unwrap(), ControlResponse::Features(_)));
        Self { config, plane }
    }

    fn snapshot(&self, response: ControlResponse) -> Result<TopologySnapshot, &'static str> {
        let ControlResponse::SnapshotEnvelope(envelope) = response else { return Err("unexpected snapshot response"); };
        open_topology_snapshot(self.config.controller_signing_key.as_deref().unwrap(),
            self.config.control_encryption_private_key.as_deref().unwrap(), &self.config.control_network_id,
            self.config.control_node_id.unwrap(), (epoch_us() / 1000) as i64, &envelope)
    }

    async fn run(&self, plan: PeerPlan, period: Duration, mut heartbeat: bool, stop: &AtomicBool) -> Vec<Value> {
        let mut records = Vec::new();
        let mut counter = 0;
        let mut clock = tokio::time::interval(period);
        clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            clock.tick().await;
            if stop.load(Ordering::Relaxed) { break; }
            let start = epoch_us();
            let timer = Instant::now();
            let request = if heartbeat {
                counter += 1;
                ControlRequest::WireguardStats(vec![WireguardStats { tunnel_id: plan.heartbeat_tunnel,
                    peer_endpoint: None, local_bridge: false, last_handshake_ms: Some((start / 1000) as i64),
                    rx_bytes: counter, tx_bytes: counter }])
            } else { ControlRequest::Snapshot };
            let response = self.plane.request(request).await;
            let end = epoch_us();
            let (status, revision) = match response {
                Ok(ControlResponse::Accepted) if heartbeat => ("ok", None),
                Ok(ControlResponse::Rejected(reason)) if reason.starts_with("control service busy") => ("busy", None),
                Ok(response) if !heartbeat => match self.snapshot(response) {
                    Ok(snapshot) => ("ok", Some(snapshot.revision)),
                    Err(_) => ("rejected", None),
                },
                Err(reason) if reason.contains("timed out") => ("timeout", None),
                Err(_) => ("transport_error", None),
                _ => ("rejected", None),
            };
            records.push(json!([if heartbeat { "heartbeat" } else { "snapshot" }, status,
                start, end, timer.elapsed().as_micros(), revision]));
            heartbeat = !heartbeat;
        }
        records
    }

    async fn verify(&self, expected: PeerPlan) {
        let snapshot = self.snapshot(self.plane.request(ControlRequest::Snapshot).await.unwrap()).unwrap();
        assert_eq!(snapshot.node_id, expected.node);
        assert_eq!(snapshot.revision, expected.revision);
        assert_eq!(snapshot.tunnels.len(), expected.tunnels.len());
        let tunnels = snapshot.tunnels.into_iter()
            .map(|t| (t.tunnel_id, (t.mtu, t.local_address.expect("missing local /31 address"))))
            .collect::<BTreeMap<_, _>>();
        assert_eq!(tunnels, expected.tunnels);
    }
}

#[derive(Deserialize)]
struct Traffic {
    period_ms: u64,
    stop_file: PathBuf,
    peers: Vec<PeerPlan>,
}

#[tokio::main]
async fn main() {
    let setup: Setup = input();
    let mut peers = HashMap::new();
    for index in 0..=setup.nodes {
        let peer = Peer::enroll(&setup, index).await;
        peers.insert(peer.config.control_node_id.unwrap(), Arc::new(peer));
    }
    line(json!({"enrolled": peers.len()}));
    let traffic: Traffic = input();
    let period = Duration::from_millis(traffic.period_ms);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_signal = stop.clone();
    tokio::spawn(async move {
        while !traffic.stop_file.exists() { tokio::time::sleep(Duration::from_millis(2)).await; }
        stop_signal.store(true, Ordering::Relaxed);
    });
    let mut tasks = JoinSet::new();
    for (index, plan) in traffic.peers.into_iter().enumerate() {
        let peer = peers[&plan.node].clone();
        let stop = stop.clone();
        tasks.spawn(async move { peer.run(plan, period, index % 2 == 0, &stop).await });
    }
    line(json!({"traffic_started": epoch_us()}));
    let mut records = Vec::new();
    while let Some(task) = tasks.join_next().await { records.extend(task.unwrap()); }
    line(json!({"records": records}));
    for expected in input::<Vec<PeerPlan>>() { peers[&expected.node].verify(expected).await; }
    line(json!({"verified": peers.len()}));
}
