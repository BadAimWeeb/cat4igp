use super::PortRange;

#[test]
fn max_port_is_exclusive() {
    let ports = PortRange::new(32000, 32000);
    assert!(ports.allocate().is_err());
    assert!(ports.restore(32000));
    assert!(ports.allocate().is_err());
}

#[test]
fn exhaustion_is_shared_and_released_ports_are_reused() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    let ports = PortRange::new(port, port + 1);
    let other = ports.clone();
    assert!(ports.allocate().is_err());
    drop(socket);
    assert_eq!(ports.allocate().unwrap(), port);
    assert!(other.allocate().is_err());
    other.release(port);
    assert_eq!(ports.allocate().unwrap(), port);
}

#[test]
fn concurrent_allocations_never_duplicate_ports() {
    let ports = PortRange::new(30000, 30004);
    let threads: Vec<_> = (0..8).map(|_| {
        let ports = ports.clone();
        std::thread::spawn(move || ports.allocate())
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
