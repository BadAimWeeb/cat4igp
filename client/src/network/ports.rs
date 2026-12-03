use std::collections::HashSet;
use std::net::{TcpListener, UdpSocket};
use std::sync::{Arc, Mutex};
use tokio::net::UdpSocket as AsyncUdpSocket;

/// Get a random unused ephemeral port for TCP
pub fn get_random_tcp_port() -> std::io::Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

/// Get a random unused ephemeral port for UDP
pub fn get_random_udp_port() -> std::io::Result<u16> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    Ok(socket.local_addr()?.port())
}

/// Send bounded delayed NAT-punch bursts before WireGuard/FEC claims the port.
pub async fn punch_udp(port: u16, peer: std::net::SocketAddr) -> std::io::Result<()> {
    let socket = AsyncUdpSocket::bind(if peer.is_ipv6() {
        format!("[::]:{port}")
    } else {
        format!("0.0.0.0:{port}")
    })
    .await?;
    for retry in 0..3 {
        for _ in 0..3 {
            socket.send_to(&[0], peer).await?;
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        if retry < 2 {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    }
    Ok(())
}

fn ipv6_unavailable(error: &std::io::Error) -> bool {
    if matches!(error.kind(), std::io::ErrorKind::Unsupported | std::io::ErrorKind::AddrNotAvailable) {
        return true;
    }
    // Rust may report these socket-creation errors as Uncategorized.
    #[cfg(unix)]
    if matches!(error.raw_os_error(), Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT)) {
        return true;
    }
    #[cfg(windows)]
    if matches!(error.raw_os_error(), Some(10043 | 10047)) { // WSAEPROTONOSUPPORT, WSAEAFNOSUPPORT
        return true;
    }
    false
}

/// Manages port allocation within a specified range
#[derive(Clone)]
pub struct PortRange {
    start: u16,
    end: u16,
    allocated: Arc<Mutex<HashSet<u16>>>,
}

impl PortRange {
    pub fn new(start: u16, end: u16) -> Self {
        Self {
            start,
            end,
            allocated: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    /// Restore an exact persisted assignment. Its socket may still belong to a
    /// surviving tunnel, and the current range applies only to new assignments.
    pub(crate) fn restore(&self, port: u16) -> bool {
        port != 0 && self.allocated.lock().unwrap().insert(port)
    }

    pub fn allocate(&self) -> std::io::Result<u16> {
        self.allocate_with(|address| UdpSocket::bind(address).map(drop))
    }

    fn allocate_with(&self, mut bind: impl FnMut(std::net::SocketAddr) -> std::io::Result<()>) -> std::io::Result<u16> {
        let mut allocated = self.allocated.lock().unwrap();
        for port in self.start.max(1)..self.end {
            if allocated.contains(&port) { continue; }
            if bind((std::net::Ipv4Addr::UNSPECIFIED, port).into()).is_err() { continue; }
            match bind((std::net::Ipv6Addr::UNSPECIFIED, port).into()) {
                Ok(_) => {},
                Err(error) if ipv6_unavailable(&error) => {},
                Err(_) => continue,
            }
            allocated.insert(port);
            return Ok(port);
        }

        Err(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "No free UDP ports in the configured port_range",
        ))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn is_reserved(&self, port: u16) -> bool {
        self.allocated.lock().unwrap().contains(&port)
    }

    /// Release an allocated port
    pub fn release(&self, port: u16) {
        self.allocated.lock().unwrap().remove(&port);
    }
}

#[cfg(test)]
#[path = "ports_test.rs"]
mod tests;
