//! OpenVPN discovery only: TCP observations describe outbound NAT mappings, not
//! inbound reachability. Actual reachability requires the pinned OpenVPN handshake.
use cat4igp_shared::control::valid_openvpn_stun_ip;
use futures_util::future::join_all;
use rand08::{RngCore, rngs::OsRng, seq::SliceRandom};
#[cfg(target_os = "linux")]
use socket2::{Domain, Protocol, Socket, Type};
use std::{net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr}, time::Duration};
use tokio::{net::UdpSocket, time::timeout};
#[cfg(target_os = "linux")]
use {std::io, tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpStream}};

const DNS_TIMEOUT: Duration = Duration::from_secs(3);
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_SERVERS: usize = 3;
const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
const HEADER_LEN: usize = 20;
const MAX_MESSAGE_LEN: usize = 1024;

// One name per operator. These plain TCP endpoints are listed in public-stun's
// packaged valid_hosts_tcp.txt; the unrelated UDP discovery feed is not used.
const TCP_SERVERS: &[(&str, u16)] = &[
    ("stun.nextcloud.com", 3478), ("stun.m-online.net", 3478),
    ("stun.wia.cz", 3478), ("stun.tula.nu", 3478),
    ("stun.sipthor.net", 3478), ("stun.dus.net", 3478),
    ("stun.mixvoip.com", 3478), ("stun.signalwire.com", 3478),
];
const UDP_SERVERS: &[(&str, u16)] = &[
    ("stun.l.google.com", 19302), ("stun.nextcloud.com", 3478),
    ("stun.m-online.net", 3478), ("stun.wia.cz", 3478),
    ("stun.tula.nu", 3478), ("stun.sipthor.net", 3478),
];

pub(super) async fn resolve_servers(ipv6: bool, tcp: bool) -> Vec<SocketAddr> {
    let names = if tcp { TCP_SERVERS } else { UDP_SERVERS };
    let mut answers = join_all(names.iter().copied().map(|name| async move {
        timeout(DNS_TIMEOUT, tokio::net::lookup_host(name)).await.ok()?.ok()
    })).await;
    answers.shuffle(&mut OsRng);
    distinct_servers(answers.into_iter().flatten(), ipv6)
}

fn distinct_servers(answers: impl IntoIterator<Item = impl Iterator<Item = SocketAddr>>, ipv6: bool) -> Vec<SocketAddr> {
    let mut servers: Vec<SocketAddr> = Vec::with_capacity(MAX_SERVERS);
    for mut addresses in answers {
        let Some(addr) = addresses.find(|addr| valid_openvpn_stun_ip(addr.ip(), ipv6)) else { continue; };
        // Do not give an aliased service another vote via its other DNS answers.
        if !servers.iter().any(|previous| previous.ip() == addr.ip()) {
            servers.push(addr);
            if servers.len() == MAX_SERVERS { break; }
        }
    }
    servers
}

// Nonresponses and malformed/wrong-family replies count against consensus.
fn majority<T: Copy + Eq>(votes: &[Option<T>]) -> Option<T> {
    let required = (votes.len() / 2 + 1).max(2);
    votes.iter().flatten().copied().find(|value| votes.iter().filter(|vote| **vote == Some(*value)).count() >= required)
}

fn request() -> [u8; HEADER_LEN] {
    let mut request = [0; HEADER_LEN];
    request[1] = 1;
    request[4..8].copy_from_slice(&COOKIE);
    OsRng.fill_bytes(&mut request[8..]);
    request
}

fn response_length(header: &[u8; HEADER_LEN], request: &[u8; HEADER_LEN]) -> Option<usize> {
    let length = u16::from_be_bytes([header[2], header[3]]) as usize;
    (header[..2] == [1, 1] && header[4..] == request[4..]
        && length % 4 == 0 && length <= MAX_MESSAGE_LEN - HEADER_LEN).then_some(length)
}

fn mapped_endpoint(mut body: &[u8], request: &[u8; HEADER_LEN], ipv6: bool) -> Option<SocketAddr> {
    let mut mapped = None;
    while !body.is_empty() {
        let [kind0, kind1, len0, len1, rest @ ..] = body else { return None; };
        let length = u16::from_be_bytes([*len0, *len1]) as usize;
        body = rest.get(length.next_multiple_of(4)..)?;
        if [*kind0, *kind1] != [0, 0x20] { continue; }
        let [_, family, port0, port1, bytes @ ..] = &rest[..length] else { return None; };
        let port = u16::from_be_bytes([*port0, *port1]) ^ 0x2112;
        let mut decoded = [0; 16];
        for ((decoded, byte), mask) in decoded.iter_mut().zip(bytes).zip(&request[4..]) {
            *decoded = byte ^ mask;
        }
        let ip = match (*family, bytes.len()) {
            (1, 4) => Ipv4Addr::new(decoded[0], decoded[1], decoded[2], decoded[3]).into(),
            (2, 16) => Ipv6Addr::from(decoded).into(),
            _ => return None,
        };
        if mapped.is_some() || port == 0 || !valid_openvpn_stun_ip(ip, ipv6) { return None; }
        mapped = Some(SocketAddr::new(ip, port));
    }
    mapped
}

fn wildcard(port: u16, ipv6: bool) -> SocketAddr {
    let ip = if ipv6 { IpAddr::V6(Ipv6Addr::UNSPECIFIED) } else { IpAddr::V4(Ipv4Addr::UNSPECIFIED) };
    SocketAddr::new(ip, port)
}

#[cfg(target_os = "linux")]
fn connect_tcp(server: SocketAddr, port: u16) -> io::Result<TcpStream> {
    let socket = Socket::new(Domain::for_address(server), Type::STREAM, Some(Protocol::TCP))?;
    if server.is_ipv6() { socket.set_only_v6(true)?; }
    socket.set_reuse_address(true)?;
    // Several distinct remote tuples use the same local source port. Abortive
    // close prevents a brief STUN exchange from leaving the port in TIME_WAIT.
    socket.set_linger(Some(Duration::ZERO))?;
    socket.set_nonblocking(true)?;
    socket.bind(&wildcard(port, server.is_ipv6()).into())?;
    if let Err(error) = socket.connect(&server.into())
        && error.raw_os_error() != Some(libc::EINPROGRESS)
    {
        return Err(error);
    }
    TcpStream::from_std(socket.into())
}

#[cfg(target_os = "linux")]
async fn tcp_exchange(mut stream: TcpStream, ipv6: bool) -> Option<SocketAddr> {
    timeout(EXCHANGE_TIMEOUT, async {
        stream.writable().await.ok()?;
        if stream.take_error().ok()?.is_some() { return None; }
        let request = request();
        stream.write_all(&request).await.ok()?;
        let mut header = [0; HEADER_LEN];
        stream.read_exact(&mut header).await.ok()?;
        let length = response_length(&header, &request)?;
        let mut body = [0; MAX_MESSAGE_LEN - HEADER_LEN];
        stream.read_exact(&mut body[..length]).await.ok()?;
        mapped_endpoint(&body[..length], &request, ipv6)
    }).await.ok().flatten()
}

// Start nonblocking connects while the caller holds the current port-offer
// state, so an already assigned port is never selected by a background task.
#[cfg(target_os = "linux")]
pub(super) fn tcp_mapping(servers: &[SocketAddr], port: u16, ipv6: bool) -> impl Future<Output = Option<SocketAddr>> + use<> {
    let streams = servers.iter().map(|&server| connect_tcp(server, port).ok()).collect::<Vec<_>>();
    async move {
        let votes = join_all(streams.into_iter().map(|stream| async move {
            tcp_exchange(stream?, ipv6).await
        })).await;
        majority(&votes)
    }
}

async fn udp_exchange(server: SocketAddr, ipv6: bool) -> Option<IpAddr> {
    timeout(EXCHANGE_TIMEOUT, async {
        let socket = UdpSocket::bind(wildcard(0, ipv6)).await.ok()?;
        socket.connect(server).await.ok()?;
        let request = request();
        socket.send(&request).await.ok()?;
        let mut packet = [0; MAX_MESSAGE_LEN + 1];
        loop {
            let received = socket.recv(&mut packet).await.ok()?;
            let Some(header) = packet[..received].first_chunk::<HEADER_LEN>() else { continue; };
            if header[8..] != request[8..] { continue; }
            let length = response_length(header, &request)?;
            if received != HEADER_LEN + length { return None; }
            return mapped_endpoint(&packet[HEADER_LEN..received], &request, ipv6).map(|address| address.ip());
        }
    }).await.ok().flatten()
}

pub(super) async fn udp_ip(ipv6: bool) -> Option<IpAddr> {
    let servers = resolve_servers(ipv6, false).await;
    let votes = join_all(servers.into_iter().map(|server| udp_exchange(server, ipv6))).await;
    majority(&votes)
}

#[cfg(all(test, target_os = "linux"))]
#[path = "openvpn_stun_test.rs"]
mod tests;
