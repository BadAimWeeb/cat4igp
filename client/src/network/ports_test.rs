use super::PortRange;

#[test]
fn max_port_is_exclusive() {
    let ports = PortRange::new(32000, 32001);
    assert_eq!(ports.allocate_with(|_| Ok(())).unwrap(), 32000);
    assert!(ports.allocate_with(|_| Ok(())).is_err());
}

#[test]
fn exhaustion_is_shared_and_released_ports_are_reused() {
    let port = 32000;
    let ports = PortRange::new(port, port + 1);
    let other = ports.clone();
    assert_eq!(ports.allocate_with(|_| Ok(())).unwrap(), port);
    assert!(other.allocate_with(|_| Ok(())).is_err());
    other.release(port);
    assert_eq!(ports.allocate_with(|_| Ok(())).unwrap(), port);
}

#[test]
fn concurrent_allocations_never_duplicate_ports() {
    let ports = PortRange::new(30000, 30004);
    let threads: Vec<_> = (0..8).map(|_| {
        let ports = ports.clone();
        std::thread::spawn(move || ports.allocate_with(|_| Ok(())))
    }).collect();
    let mut allocated = Vec::new();
    for thread in threads {
        match thread.join().unwrap() {
            Ok(port) => allocated.push(port),
            Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::AddrNotAvailable),
        }
    }
    allocated.sort_unstable();
    assert_eq!(allocated, vec![30000, 30001, 30002, 30003]);
}

#[test]
fn occupied_udp_port_is_skipped() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let occupied = socket.local_addr().unwrap().port();
    let ports = PortRange::new(occupied, occupied.saturating_add(64));
    assert!(ports.allocate().unwrap() > occupied);
}

#[test]
fn ipv6_port_conflict_is_skipped() {
    let Ok(socket) = std::net::UdpSocket::bind("[::1]:0") else { return };
    let occupied = socket.local_addr().unwrap().port();
    let ports = PortRange::new(occupied, occupied.saturating_add(64));
    assert!(ports.allocate().unwrap() > occupied);
}

#[cfg(unix)]
#[test]
fn ipv4_allocation_works_without_ipv6_socket_support() {
    for errno in [libc::EAFNOSUPPORT, libc::EPROTONOSUPPORT, libc::EADDRNOTAVAIL] {
        let ports = PortRange::new(32000, 32001);
        assert_eq!(ports.allocate_with(|addr| {
            if addr.is_ipv4() { Ok(()) } else { Err(std::io::Error::from_raw_os_error(errno)) }
        }).unwrap(), 32000);
    }
}
