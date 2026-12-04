use cat4igp_shared::control::{CONTROL_PROTOCOL_VERSION, EnrollmentBundle};
use diesel::{Connection, SqliteConnection};
use libp2p::{PeerId, identity};
use std::{env, ffi::OsString, io::{self, Read}, net::{IpAddr, SocketAddr}};

fn addresses(endpoints: &[OsString], peer: PeerId) -> Result<Vec<String>, String> {
    if !(1..=16).contains(&endpoints.len()) {
        return Err("provide 1–16 endpoints as hostname:port, IPv4:port, or [IPv6]:port".into());
    }
    let mut result = Vec::with_capacity(endpoints.len());
    for (i, endpoint) in endpoints.iter().enumerate() {
        let invalid = || format!("invalid bootstrap endpoint #{}", i + 1);
        let endpoint = endpoint.to_str().ok_or_else(invalid)?;
        let (kind, host, port) = if let Ok(addr) = endpoint.parse::<SocketAddr>() {
            let ip = addr.ip();
            if ip.is_unspecified() || ip.is_multicast() || ip == IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
                || matches!(addr, SocketAddr::V6(v6) if v6.scope_id() != 0) {
                return Err(invalid());
            }
            (if ip.is_ipv4() { "ip4" } else { "ip6" }, ip.to_string(), addr.port())
        } else {
            let (host, port) = endpoint.rsplit_once(':').ok_or_else(invalid)?;
            let host = host.strip_suffix('.').unwrap_or(host);
            if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') || !host.split('.').all(|label| {
                (1..=63).contains(&label.len()) && !label.starts_with('-') && !label.ends_with('-')
                    && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }) { return Err(invalid()); }
            let port: u16 = port.parse().map_err(|_| invalid())?;
            let host = host.to_ascii_lowercase();
            for kind in ["dns4", "dns6"] {
                let address = format!("/{kind}/{host}/tcp/{port}/p2p/{peer}");
                if port == 0 || address.len() > 256 { return Err(invalid()); }
                if !result.contains(&address) { result.push(address); }
            }
            continue;
        };
        let address = format!("/{kind}/{host}/tcp/{port}/p2p/{peer}");
        if port == 0 { return Err(invalid()); }
        if !result.contains(&address) { result.push(address); }
    }
    if result.len() > 16 { return Err("bundle exceeds 16 bootstrap addresses (each hostname can add two)".into()); }
    Ok(result)
}

pub(super) fn run(endpoints: &[OsString]) -> Result<(), String> {
    let database = env::var("DATABASE_URL").map_err(|_| "DATABASE_URL must be set")?;
    if !std::path::Path::new(&database).is_file() { return Err("DATABASE_URL must point to an initialized controller database".into()); }
    let mut conn = SqliteConnection::establish(&database).map_err(|e| e.to_string())?;
    crate::db::migrate(&mut conn, false)?;
    let setting = |conn: &mut SqliteConnection, name| crate::db::get_setting(conn, name)
        .map_err(|_| format!("missing controller setting {name}; start the controller first"));
    let key = identity::Keypair::from_protobuf_encoding(&crate::hex_decode(&setting(&mut conn, "control_private_key")?)?)
        .map_err(|_| "stored controller identity is invalid")?;
    let public = key.public();
    let peer = public.to_peer_id();
    let bootstrap_addresses = addresses(endpoints, peer)?;
    let private_network_key = env::var("CONTROL_PRIVATE_NETWORK_KEY").map_err(|_| "CONTROL_PRIVATE_NETWORK_KEY must be set")?;
    private_network_key.parse::<libp2p::pnet::PreSharedKey>().map_err(|_| "invalid CONTROL_PRIVATE_NETWORK_KEY")?;
    let mut invitation = String::new();
    io::stdin().take(259).read_to_string(&mut invitation).map_err(|_| "cannot read invitation code from stdin")?;
    let invitation_code = invitation.trim_end_matches(['\r', '\n']);
    if invitation_code.is_empty() || invitation_code.len() > 256 || invitation_code.bytes().any(|b| b.is_ascii_control()) {
        return Err("provide one invitation code on stdin (1–256 bytes)".into());
    }
    let bundle = EnrollmentBundle {
        version: CONTROL_PROTOCOL_VERSION,
        bootstrap_addresses,
        controller_peer_id: peer.to_string(),
        controller_signing_key: crate::hex_encode(&public.encode_protobuf()),
        network_id: setting(&mut conn, "control_network_id")?,
        private_network_key,
        invitation_code: invitation_code.to_owned(),
    };
    serde_json::to_writer_pretty(io::stdout().lock(), &bundle).map_err(|e| e.to_string())?;
    println!();
    Ok(())
}

#[cfg(test)]
#[test]
fn enrollment_bundle_custom_endpoints() {
    let peer = identity::Keypair::generate_ed25519().public().to_peer_id();
    let parse = |endpoints: &[&str]| addresses(&endpoints.iter().map(OsString::from).collect::<Vec<_>>(), peer);
    assert_eq!(parse(&["Mesh.Example:443", "192.0.2.5:2025", "[2001:db8::5]:2026", "mesh.example.:443"]).unwrap(), [
        format!("/dns4/mesh.example/tcp/443/p2p/{peer}"), format!("/dns6/mesh.example/tcp/443/p2p/{peer}"),
        format!("/ip4/192.0.2.5/tcp/2025/p2p/{peer}"), format!("/ip6/2001:db8::5/tcp/2026/p2p/{peer}"),
    ]);
    assert!(parse(&[]).is_err());
    assert!(parse(&["192.0.2.1:10"; 17]).is_err());
    let hosts: Vec<_> = (0..9).map(|i| format!("host{i}.example:443")).collect();
    assert!(parse(&hosts.iter().map(String::as_str).collect::<Vec<_>>()).is_err());
    for value in ["0.0.0.0:80", "[::]:80", "224.0.0.1:80", "[ff02::1]:80", "255.255.255.255:80", "host:0", "host", "https://host:443", "2001:db8::5:443", "bad..host:80", "999.0.0.1:80"] {
        assert!(parse(&[value]).is_err(), "accepted {value}");
    }
}
