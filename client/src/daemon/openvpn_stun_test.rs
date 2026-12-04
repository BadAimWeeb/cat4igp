use super::*;
use tokio::net::TcpListener;

fn reply(request: &[u8; HEADER_LEN], endpoint: SocketAddr) -> Vec<u8> {
    let (family, address) = match endpoint.ip() {
        IpAddr::V4(ip) => (1, ip.octets().to_vec()),
        IpAddr::V6(ip) => (2, ip.octets().to_vec()),
    };
    let mut reply = request.to_vec();
    reply[0] = 1;
    reply[3] = (8 + address.len()) as u8;
    reply.extend_from_slice(&[0, 0x20, 0, (4 + address.len()) as u8, 0, family]);
    reply.extend_from_slice(&(endpoint.port() ^ 0x2112).to_be_bytes());
    reply.extend(address.iter().zip(&request[4..]).map(|(byte, mask)| byte ^ mask));
    reply
}

#[test]
fn one_vote_per_service_and_resolved_address() {
    let a = "1.1.1.1:3478".parse().unwrap();
    let a_alias = "1.1.1.1:443".parse().unwrap();
    let b = "8.8.4.4:3478".parse().unwrap();
    let c = "8.8.8.8:3478".parse().unwrap();
    let v6 = "[2606:4700::1111]:3478".parse().unwrap();
    let answers = || [vec![v6, a, c], vec![a_alias, c], vec![b]].into_iter().map(Vec::into_iter);
    assert_eq!(distinct_servers(answers(), false), [a, b]);
    assert_eq!(distinct_servers(answers(), true), [v6]);
    assert_eq!(majority(&[Some(a)]), None);
    assert_eq!(majority(&[Some(a), Some(a_alias), None]), None);
    assert_eq!(majority(&[Some(a), Some(a), None]), Some(a));
    assert_eq!(majority(&[Some(a), Some(a), None, None]), None);
}

#[test]
fn response_validation_is_family_specific_and_checks_entire_message() {
    let request = request();
    for (ip, ipv6, valid) in [
        ("1.2.3.4", false, true), ("1.2.3.4", true, false),
        ("10.2.3.4", false, false), ("100.64.3.4", false, false),
        ("127.0.0.1", false, false), ("169.254.1.2", false, false),
        ("2606:4700::1111", true, true), ("2606:4700::1111", false, false),
        ("fc00::1", true, false), ("fe80::1", true, false), ("::ffff:1.2.3.4", true, false),
    ] {
        let endpoint = SocketAddr::new(ip.parse().unwrap(), 1194);
        let response = reply(&request, endpoint);
        assert_eq!(mapped_endpoint(&response[HEADER_LEN..], &request, ipv6), valid.then_some(endpoint), "{ip}");
    }
    let mut response = reply(&request, "1.2.3.4:1194".parse().unwrap());
    response.extend_from_slice(&[0x80, 0x22, 0, 4]); // truncated optional attribute after a valid one
    assert_eq!(mapped_endpoint(&response[HEADER_LEN..], &request, false), None);
    let mut response = reply(&request, "1.2.3.4:0".parse().unwrap());
    assert_eq!(mapped_endpoint(&response[HEADER_LEN..], &request, false), None);
    response[8] ^= 1;
    assert_eq!(response_length(response[..HEADER_LEN].try_into().unwrap(), &request), None);
}

async fn serve(listener: TcpListener, port: u16, mapping: SocketAddr, corrupt: bool) {
    let (mut stream, source) = timeout(EXCHANGE_TIMEOUT, listener.accept()).await.unwrap().unwrap();
    assert_eq!(source.port(), port);
    let mut request = [0; HEADER_LEN];
    stream.read_exact(&mut request).await.unwrap();
    assert_eq!(request[..8], [0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42]);
    let mut response = reply(&request, mapping);
    if corrupt {
        response[8] ^= 1;
        stream.write_all(&response).await.unwrap();
        return;
    }
    for chunk in response.chunks(3) {
        stream.write_all(chunk).await.unwrap();
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn tcp_votes_use_the_requested_source_port_and_accept_fragmented_frames() {
    for (loopback, mapping) in [("127.0.0.1", "1.2.3.4:4567"), ("::1", "[2606:4700::1111]:4567")] {
        let loopback = loopback.parse::<IpAddr>().unwrap();
        let source = SocketAddr::new(loopback, 0);
        let reservation = TcpListener::bind(source).await.unwrap();
        let a = TcpListener::bind(source).await.unwrap();
        let b = TcpListener::bind(source).await.unwrap();
        let c = TcpListener::bind(source).await.unwrap();
        let servers = [a.local_addr().unwrap(), b.local_addr().unwrap(), c.local_addr().unwrap()];
        let port = reservation.local_addr().unwrap().port();
        let mapping = mapping.parse::<SocketAddr>().unwrap();
        assert!(connect_tcp(servers[0], port).is_err(), "must not bind an occupied listener port");
        drop(reservation);
        let (result, (), (), ()) = tokio::join!(tcp_mapping(&servers, port, loopback.is_ipv6()),
            serve(a, port, mapping, false), serve(b, port, mapping, false), serve(c, port, mapping, true));
        assert_eq!(result, Some(mapping));
        TcpListener::bind(SocketAddr::new(loopback, port)).await.unwrap();
    }
}
