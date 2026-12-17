use super::*;
use crate::config::{ClientConfig, OpenvpnConfig};
use crate::tunnel::openvpn::tests::{CERT, CERT_PIN, KEY, dialer, fast, listener, sh, spec};
use cat4igp_shared::control::OpenvpnDevice;
use std::path::Path;

fn snapshot(openvpn_tunnels: Vec<OpenvpnTunnelInfo>) -> TopologySnapshot {
    TopologySnapshot { node_id: 1, revision: 1, tunnels: vec![], l2tp_tunnels: vec![], l2tp_v2_tunnels: vec![], l2tp_availability: None, openvpn_tunnels }
}

#[test]
fn port_scan_advances_on_exhausted_windows_and_handles_the_last_tcp_port() {
    let range = TcpPortRange { min: 1, max: 65536 };
    let mut cursor = Some(65280);
    let mut checked = 0;
    let offers = scan_ports(range, &mut cursor, |port| {
        checked += 1;
        port == 65535
    });
    assert_eq!(offers, [65535]);
    assert_eq!(checked, PORT_SCAN_BUDGET);
    assert_eq!(cursor, Some(1));
    assert_eq!(scan_ports(range, &mut cursor, |_| true), (1..=OPENVPN_LISTENER_PORT_LIMIT as u16).collect::<Vec<_>>());
}

#[test]
fn tcp_stun_keeps_claimed_mapping_and_schedules_other_offered_ports() {
    let mut cache = TcpStunFamily::default();
    let start = Instant::now();
    let (reported, batch) = cache.report(&[1234, 1235], std::iter::empty(), start);
    assert!(reported.is_empty());
    assert_eq!(batch, [1234, 1235]);
    assert!(cache.report(&[1234, 1235], std::iter::empty(), start).1.is_empty());
    let mapped = "8.8.8.8:5432".parse().unwrap();
    assert!(cache.complete(1234, start, Some(mapped)));
    assert!(!cache.complete(1235, start, None));
    cache.probing = false;
    let now = start + TCP_STUN_TTL;
    let (candidates, batch) = cache.report(&[1235, 1236], [1234].into_iter(), now);
    assert_eq!(candidates, [OpenvpnTcpCandidate { local_port: 1234, endpoint: mapped }]);
    assert_eq!(batch, [1235, 1236]);
    let (released, _) = cache.report(&[1234, 1235, 1236], std::iter::empty(), now);
    assert!(released.is_empty(), "expired mapping must not be offered for a new listener");
}

#[tokio::test]
async fn occupied_and_out_of_range_listener_assignments_are_explicitly_unavailable() {
    let occupied = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = occupied.local_addr().unwrap().port();
    let mut config = ClientConfig::default();
    config.tcp_port_range = TcpPortRange { min: port, max: u32::from(port) + 1 };
    let memory = DaemonMemory::new(config);
    let (held, _) = memory.openvpn_listener_ports().await;
    assert!(held.ipv4.is_empty() && held.unavailable.is_empty());

    let mut assigned = spec(listener("0.0.0.0"), OpenvpnDevice::Tun);
    assigned.transport = OpenvpnTransport::Listener { bind: (Ipv4Addr::UNSPECIFIED, port).into() };
    let mut out_of_range = second();
    out_of_range.transport = OpenvpnTransport::Listener { bind: (Ipv4Addr::UNSPECIFIED, 1).into() };
    assert!(memory.reconcile_openvpn(&snapshot(vec![assigned, out_of_range])).await.0.is_err());
    let (held, _) = memory.openvpn_listener_ports().await;
    assert!(held.ipv4.is_empty());
    assert_eq!(held.unavailable, [port, 1]);
}

#[tokio::test]
async fn deleted_listener_is_offered_again() {
    let socket = std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    let port = socket.local_addr().unwrap().port();
    drop(socket);
    let memory = DaemonMemory::new(ClientConfig {
        tcp_port_range: TcpPortRange { min: port, max: u32::from(port) + 1 }, ..Default::default()
    });
    let mut info = spec(listener("0.0.0.0"), OpenvpnDevice::Tun);
    info.transport = OpenvpnTransport::Listener { bind: (Ipv4Addr::UNSPECIFIED, port).into() };
    memory.reconcile_openvpn(&snapshot(vec![info])).await.0.unwrap_err();
    assert!(memory.openvpn_listener_ports().await.0.ipv4.is_empty());
    let (result, released) = memory.reconcile_openvpn(&snapshot(vec![])).await;
    result.unwrap();
    assert!(released);
    assert_eq!(memory.openvpn_listener_ports().await.0.ipv4, [port]);
}


fn configured() -> (tempfile::TempDir, DaemonMemory) {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let (certificate, private_key) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
    std::fs::write(&certificate, CERT).unwrap();
    std::fs::write(&private_key, KEY).unwrap();
    std::fs::set_permissions(&private_key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut config = ClientConfig::default();
    config.openvpn = Some(OpenvpnConfig { enabled: true, certificate: Some(certificate), private_key: Some(private_key) });
    (dir, DaemonMemory::new(config))
}

fn second() -> OpenvpnTunnelInfo {
    let mut info = spec(dialer("192.0.2.9:1194"), OpenvpnDevice::Tap);
    info.tunnel_id = 8;
    (info.local_address, info.peer_address) = (Ipv4Addr::new(169, 254, 80, 3), Ipv4Addr::new(169, 254, 80, 2));
    info
}

async fn inject(memory: &DaemonMemory, info: &OpenvpnTunnelInfo, script: &str) {
    let process = OpenvpnProcess::start(Path::new("/bin/sh"), format!("cat0test{}", info.tunnel_id), sh(script), fast()).unwrap();
    memory.openvpn.lock().await.insert(info.tunnel_id, ActiveOpenvpn { info: info.clone(), process, local_pin: CERT_PIN.parse().unwrap(), cleanup_pending: false, interface_pending: false });
}

#[tokio::test]
async fn pending_ip_dialer_reports_only_an_overdue_initial_connection() {
    let (_directory, memory) = configured();
    let dialer = second();
    inject(&memory, &dialer, "exec sleep 60").await;
    let now = Instant::now();
    let mut active = memory.openvpn.lock().await;
    let entry = active.get_mut(&dialer.tunnel_id).unwrap();
    entry.interface_pending = true;
    assert!(entry.dial_failure(now).is_none());
    let failure = entry.dial_failure(now + TCP_DIAL_FAILURE).unwrap();
    assert_eq!(failure.tunnel_id, dialer.tunnel_id);
    assert_eq!(failure.endpoint, "192.0.2.9:1194".parse().unwrap());
    entry.process.stop().await.unwrap();
    assert!(entry.dial_failure(now + TCP_DIAL_FAILURE).is_none());
}

async fn ids(memory: &DaemonMemory) -> Vec<i32> {
    let mut ids: Vec<_> = memory.openvpn.lock().await.keys().copied().collect();
    ids.sort();
    ids
}

#[tokio::test]
async fn revocation_and_peer_pin_rotation_stop_only_affected_tunnels() {
    let (_dir, memory) = configured();
    let (first, second) = (spec(listener("0.0.0.0"), OpenvpnDevice::Tun), second());
    inject(&memory, &first, "exec sleep 60").await;
    inject(&memory, &second, "exec sleep 60").await;
    memory.remove_stale_openvpn(&snapshot(vec![first.clone(), second.clone()])).await.unwrap();
    assert_eq!(ids(&memory).await, [7, 8]);
    // Controller deletion or peer revocation removes the tunnel from the snapshot.
    memory.remove_stale_openvpn(&snapshot(vec![first.clone()])).await.unwrap();
    assert_eq!(ids(&memory).await, [7]);
    let mut rotated = first.clone();
    rotated.peer_fingerprint = OpenvpnFingerprint([1; 32]);
    memory.remove_stale_openvpn(&snapshot(vec![rotated])).await.unwrap();
    assert!(ids(&memory).await.is_empty());
}

#[tokio::test]
async fn exited_process_and_local_certificate_rotation_force_recreation() {
    let (_dir, memory) = configured();
    let (first, second) = (spec(listener("0.0.0.0"), OpenvpnDevice::Tun), second());
    inject(&memory, &first, "exit 1").await;
    inject(&memory, &second, "exec sleep 60").await;
    memory.openvpn.lock().await.get_mut(&8).unwrap().local_pin = OpenvpnFingerprint([9; 32]);
    tokio::time::timeout(Duration::from_secs(5), async {
        while memory.openvpn.lock().await[&7].process.failure().is_none() { tokio::time::sleep(Duration::from_millis(10)).await; }
    }).await.unwrap();
    // Unchanged infos: only process health and the local pin differ.
    memory.remove_stale_openvpn(&snapshot(vec![first, second])).await.unwrap();
    assert!(ids(&memory).await.is_empty());
}

#[tokio::test]
async fn unproven_cleanup_is_retained_and_shutdown_continues() {
    let (_dir, memory) = configured();
    let (first, second) = (spec(listener("0.0.0.0"), OpenvpnDevice::Tun), second());
    inject(&memory, &first, "exec sleep 60").await;
    inject(&memory, &second, "exec sleep 60").await;
    memory.openvpn.lock().await.get_mut(&7).unwrap().process.set_interface_for_test("lo");
    let error = memory.remove_stale_openvpn(&snapshot(vec![second.clone()])).await.unwrap_err();
    assert!(error.contains("OpenVPN 7") && error.contains("still present"), "{error}");
    assert!(memory.openvpn.lock().await[&7].cleanup_pending);
    // A pending entry is never treated as healthy, even if the snapshot restores it.
    memory.reconcile_openvpn(&snapshot(vec![first.clone(), second.clone()])).await.0.unwrap();
    assert!(memory.remove_stale_openvpn(&snapshot(vec![first, second])).await.unwrap_err().contains("OpenVPN 7"));
    assert!(memory.cleanup_openvpn().await.unwrap_err().contains("OpenVPN 7"));
    assert_eq!(ids(&memory).await, [7]);
}

#[tokio::test]
async fn disabled_backend_fails_closed() {
    let memory = DaemonMemory::new(ClientConfig { openvpn: Some(OpenvpnConfig { enabled: false, ..automatic() }), ..Default::default() });
    assert_eq!(memory.openvpn_fingerprint(), None);
    let mut info = spec(listener("0.0.0.0"), OpenvpnDevice::Tun);
    info.transport = OpenvpnTransport::Listener { bind: "0.0.0.0:51820".parse().unwrap() };
    let error = memory.reconcile_openvpn(&snapshot(vec![info])).await.0.unwrap_err();
    assert!(error.contains("OpenVPN 7") && error.contains("disabled in client configuration"), "{error}");
    assert!(ids(&memory).await.is_empty());
}

#[tokio::test]
async fn snapshot_conflicts_are_rejected_before_probing() {
    let (_dir, memory) = configured();
    let first = spec(listener("0.0.0.0"), OpenvpnDevice::Tun);
    let mut reused = second();
    reused.local_address = first.peer_address;
    reused.peer_address = first.local_address;
    let error = memory.reconcile_openvpn(&snapshot(vec![first.clone(), reused])).await.0.unwrap_err();
    assert!(error.contains("OpenVPN 7: OpenVPN /31 pair reused") && error.contains("OpenVPN 8: OpenVPN /31 pair reused"), "{error}");

    let mut port = second();
    port.transport = listener("192.0.2.1");
    let error = memory.reconcile_openvpn(&snapshot(vec![first.clone(), port])).await.0.unwrap_err();
    assert!(error.contains("listener address reused"), "{error}");

    let mut out_of_range = first.clone();
    out_of_range.transport = OpenvpnTransport::Listener { bind: "0.0.0.0:52000".parse().unwrap() };
    assert!(memory.reconcile_openvpn(&snapshot(vec![out_of_range])).await.0.unwrap_err().contains("outside tcp_port_range"));
    let memory_without_backend = DaemonMemory::new(ClientConfig { openvpn: Some(OpenvpnConfig { enabled: false, ..automatic() }), ..Default::default() });
    for port in [51820, 51999] {
        let mut allowed = first.clone();
        allowed.transport = OpenvpnTransport::Listener { bind: (Ipv4Addr::UNSPECIFIED, port).into() };
        assert!(memory_without_backend.reconcile_openvpn(&snapshot(vec![allowed])).await.0.unwrap_err().contains("disabled in client configuration"),
            "TCP port {port} must pass range checks despite sharing the UDP range");
    }

    let mut overlap = snapshot(vec![first]);
    overlap.tunnels.push(serde_json::from_value(serde_json::json!({
        "tunnel_id": 10, "peer_node_id": 2, "public_key": "", "preferred_port": 0,
        "local_address": "169.254.80.1", "local_answered": "Answered", "remote_response": "Answered",
        "mtu": 1420, "endpoint_ipv6": false, "fec": false, "faketcp": false, "created_at": 0, "updated_at": 0,
    })).unwrap());
    assert!(memory.reconcile_openvpn(&overlap).await.0.unwrap_err().contains("WireGuard pair"));
    assert!(ids(&memory).await.is_empty());
}

#[tokio::test]
async fn invalid_controller_info_is_rejected_and_replaces_active_tunnel() {
    let (_dir, memory) = configured();
    let first = spec(listener("0.0.0.0"), OpenvpnDevice::Tun);
    inject(&memory, &first, "exec sleep 60").await;
    let mut invalid = first.clone();
    invalid.peer_address = Ipv4Addr::new(169, 254, 80, 7);
    let topology = snapshot(vec![invalid]);
    memory.remove_stale_openvpn(&topology).await.unwrap();
    assert!(memory.reconcile_openvpn(&topology).await.0.unwrap_err().contains("/31"));
    assert!(ids(&memory).await.is_empty());
}

fn command(args: &[&str]) {
    let output = std::process::Command::new("ip").args(args).output().unwrap();
    assert!(output.status.success(), "ip {args:?}: {}", String::from_utf8_lossy(&output.stderr));
}

fn automatic() -> OpenvpnConfig { OpenvpnConfig { enabled: true, certificate: None, private_key: None } }

/// (device, listener bind, dialer remote): TUN over IPv4, TAP over an IPv6 wildcard listener.
fn modes() -> [(OpenvpnDevice, &'static str, &'static str); 2] {
    [(OpenvpnDevice::Tun, "0.0.0.0:51820", "192.0.2.1:51820"), (OpenvpnDevice::Tap, "[::]:51821", "[fd00:192::1]:51821")]
}

fn pair_info(index: usize, listener: bool, peer_fingerprint: OpenvpnFingerprint) -> OpenvpnTunnelInfo {
    let (device, bind, remote) = modes()[index];
    let base = 2 * index as u8;
    let (local, peer) = if listener { (base, base + 1) } else { (base + 1, base) };
    OpenvpnTunnelInfo {
        tunnel_id: index as i32 + 1, peer_node_id: if listener { 2 } else { 1 }, device,
        transport: if listener { OpenvpnTransport::Listener { bind: bind.parse().unwrap() } } else { OpenvpnTransport::Dialer { remote: remote.parse().unwrap() } },
        local_address: Ipv4Addr::new(169, 254, 90, local), peer_address: Ipv4Addr::new(169, 254, 90, peer),
        peer_fingerprint, mtu: 9000,
    }
}

async fn marker(output: &mut tokio::io::BufReader<tokio::process::ChildStdout>, marker: &str) {
    use tokio::io::AsyncBufReadExt;
    let mut line = String::new();
    loop {
        line.clear();
        let count = tokio::time::timeout(Duration::from_secs(30), output.read_line(&mut line)).await.unwrap().unwrap();
        assert!(count != 0, "peer exited before {marker}");
        if line.contains(marker) { break; }
    }
}

#[tokio::test]
#[ignore = "requires root in an isolated network namespace, openvpn >= 2.6 and unshare"]
async fn paired_tcp_tunnels_carry_traffic_and_revocation_removes_them() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    const EXACT: &str = "daemon::daemon_memory::openvpn::tests::paired_tcp_tunnels_carry_traffic_and_revocation_removes_them";
    if let Some(dir) = std::env::var_os("CAT4IGP_OPENVPN_TEST_CHILD") {
        let mut input = BufReader::new(tokio::io::stdin());
        let mut buffer = String::new();
        println!("OPENVPN_CHILD_WAITING");
        input.read_line(&mut buffer).await.unwrap();
        command(&["link", "set", "lo", "up"]);
        command(&["link", "set", "vethpeer", "up"]);
        command(&["address", "add", "192.0.2.2/24", "dev", "vethpeer"]);
        command(&["-6", "address", "add", "fd00:192::2/64", "dev", "vethpeer", "nodad"]);
        let dir = Path::new(&dir);
        let peer = identity::load(&automatic(), &dir.join("a")).unwrap().pin;
        let mut client = ClientConfig::default();
        client.openvpn = Some(automatic());
        client.data_dir = dir.join("b");
        let memory = DaemonMemory::new(client);
        for index in 0..modes().len() {
            let info = pair_info(index, false, peer);
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                memory.apply_topology_snapshot(snapshot(vec![info.clone()]), "").await.unwrap();
                if !memory.openvpn.lock().await[&info.tunnel_id].interface_pending { break; }
                assert!(Instant::now() < deadline, "dialer device did not appear for mode {index}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            println!("OPENVPN_CHILD_READY_{index}");
            buffer.clear();
            input.read_line(&mut buffer).await.unwrap();
        }
        memory.apply_topology_snapshot(snapshot(vec![]), "").await.unwrap();
        assert!(ids(&memory).await.is_empty());
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    identity::ensure(&dir.path().join("a")).unwrap();
    identity::ensure(&dir.path().join("b")).unwrap();
    let b_pin = identity::load(&automatic(), &dir.path().join("b")).unwrap().pin;
    command(&["link", "set", "lo", "up"]);
    command(&["link", "add", "vethhost", "type", "veth", "peer", "name", "vethpeer"]);
    command(&["link", "set", "vethhost", "up"]);
    command(&["address", "add", "192.0.2.1/24", "dev", "vethhost"]);
    command(&["-6", "address", "add", "fd00:192::1/64", "dev", "vethhost", "nodad"]);
    let mut child = tokio::process::Command::new("unshare").arg("-n").arg(std::env::current_exe().unwrap())
        .args(["--exact", EXACT, "--ignored", "--nocapture"])
        .env("CAT4IGP_OPENVPN_TEST_CHILD", dir.path())
        .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).kill_on_drop(true).spawn().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut input = child.stdin.take().unwrap();
    marker(&mut output, "OPENVPN_CHILD_WAITING").await;
    command(&["link", "set", "vethpeer", "netns", &child.id().unwrap().to_string()]);
    input.write_all(b"go\n").await.unwrap();
    let mut client = ClientConfig::default();
    client.openvpn = Some(automatic());
    client.data_dir = dir.path().join("a");
    let memory = DaemonMemory::new(client);
    assert_eq!(memory.openvpn_fingerprint(), Some(identity::load(&automatic(), &dir.path().join("a")).unwrap().pin));
    for index in 0..modes().len() {
        let info = pair_info(index, true, b_pin);
        let interface = crate::tunnel::openvpn::validate(&info).unwrap();
        memory.apply_topology_snapshot(snapshot(vec![info.clone()]), "").await.unwrap();
        marker(&mut output, &format!("OPENVPN_CHILD_READY_{index}")).await;
        let peer = info.peer_address.to_string();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
        loop {
            let payload = (info.mtu - 28).to_string(); // IPv4 and ICMP headers.
            let ping = tokio::process::Command::new("ping").args(["-n", "-c", "1", "-W", "1", "-s", &payload, "-M", "do", "-I", &interface, &peer]).output().await.unwrap();
            if ping.status.success() { break; }
            assert!(tokio::time::Instant::now() < deadline, "mode {index}: no traffic over {interface}");
        }
        assert!(memory.openvpn.lock().await[&info.tunnel_id].process.is_connected());
        // Revocation: the controller drops the tunnel; device and process disappear.
        memory.apply_topology_snapshot(snapshot(vec![]), "").await.unwrap();
        assert!(!crate::tunnel::openvpn::interface_exists(&interface));
        assert!(ids(&memory).await.is_empty());
        input.write_all(b"next\n").await.unwrap();
    }
    assert!(child.wait().await.unwrap().success());
}
