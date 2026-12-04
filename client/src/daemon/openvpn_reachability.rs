use super::Daemon;
use super::openvpn_stun;
use cat4igp_shared::control::{OpenvpnReachability, OpenvpnReachableAddress, valid_openvpn_stun_ip};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, atomic::Ordering};
use std::time::Duration;
use tokio::time::{Instant, timeout};

const DNS_TIMEOUT: Duration = Duration::from_secs(3);
const STUN_REFRESH: Duration = Duration::from_secs(4 * 60);
const STUN_TTL: Duration = Duration::from_secs(5 * 60);
const STUN_RETRY: Duration = Duration::from_secs(2 * 60);

#[derive(Default)]
pub(super) struct StunCache([StunEntry; 2]);

#[derive(Default)]
struct StunEntry {
    observation: Option<(IpAddr, Instant)>,
    next_probe: Option<Instant>,
    probing: bool,
}

impl StunEntry {
    fn poll(&mut self, now: Instant) -> (Option<IpAddr>, bool) {
        let start = !self.probing && self.next_probe.is_none_or(|next| now >= next);
        self.probing |= start;
        (self.observation.filter(|(_, expires)| now < *expires).map(|(ip, _)| ip), start)
    }

    fn complete(&mut self, now: Instant, ip: Option<IpAddr>) {
        self.probing = false;
        if let Some(ip) = ip {
            self.observation = Some((ip, now + STUN_TTL));
        }
        self.next_probe = Some(now + if ip.is_some() { STUN_REFRESH } else { STUN_RETRY });
    }
}

pub(super) async fn resolve_configured(hostname: &str, port: u16, ipv6: bool) -> Result<SocketAddr, String> {
    let mut addresses = timeout(DNS_TIMEOUT, tokio::net::lookup_host((hostname, port)))
        .await
        .map_err(|_| format!("timed out resolving {hostname}"))?
        .map_err(|error| format!("failed to resolve {hostname}: {error}"))?;
    let address = addresses.find(|address| address.is_ipv6() == ipv6)
        .ok_or_else(|| format!("{hostname} has no requested address family"))?;
    if address.ip().is_unspecified() || address.ip().is_multicast() {
        return Err("configured endpoint is unspecified or multicast".into());
    }
    Ok(address)
}

impl Daemon {
    pub(super) async fn openvpn_reachability(&self) -> OpenvpnReachability {
        let (ipv4, ipv6) = self.hostnames.lock().await.clone();
        let (ipv4, ipv6) = tokio::join!(
            self.openvpn_family(ipv4.as_deref(), false),
            self.openvpn_family(ipv6.as_deref(), true),
        );
        OpenvpnReachability { ipv4, ipv6 }
    }

    async fn openvpn_family(&self, hostname: Option<&str>, ipv6: bool) -> Option<OpenvpnReachableAddress> {
        if let Some(hostname) = hostname {
            // An explicit hostname is authoritative, even when resolution fails.
            let ip = resolve_configured(hostname, 0, ipv6).await.ok()?.ip();
            return Some(OpenvpnReachableAddress { ip, configured: true });
        }
        let family = usize::from(ipv6);
        let (observed, start) = self.openvpn_stun.lock().unwrap().0[family].poll(Instant::now());
        if start {
            let mut tasks = self.tasks.lock().unwrap();
            if !self.stopped.load(Ordering::SeqCst) {
                let cache = Arc::clone(&self.openvpn_stun);
                let wake = Arc::clone(&self.control_wake);
                tasks.spawn(async move {
                    let ip = openvpn_stun::udp_ip(ipv6).await
                        .filter(|&ip| assigned_to_up_interface(ip));
                    cache.lock().unwrap().0[family].complete(Instant::now(), ip);
                    if ip.is_some() {
                        wake.notify_one();
                    }
                });
            }
        }
        direct_address(observed?, ipv6, assigned_to_up_interface)
    }

    #[cfg(target_os = "linux")]
    pub(super) async fn openvpn_listener_report(&self) -> cat4igp_shared::control::OpenvpnListenerPorts {
        let (report, batches) = self.memory.openvpn_listener_ports().await;
        let mut tasks = self.tasks.lock().unwrap();
        if !self.stopped.load(Ordering::SeqCst) {
            for (family, ports) in batches.into_iter().enumerate() {
                if ports.is_empty() { continue; }
                let memory = Arc::clone(&self.memory);
                let wake = Arc::clone(&self.control_wake);
                tasks.spawn(async move {
                    let ipv6 = family == 1;
                    let servers = openvpn_stun::resolve_servers(ipv6, true).await;
                    if memory.probe_openvpn_tcp(ports, ipv6, &servers).await {
                        wake.notify_one();
                    }
                });
            }
        }
        report
    }
}

fn direct_address(ip: IpAddr, ipv6: bool, assigned: impl FnOnce(IpAddr) -> bool) -> Option<OpenvpnReachableAddress> {
    if !valid_openvpn_stun_ip(ip, ipv6) {
        return None;
    }
    assigned(ip).then_some(OpenvpnReachableAddress { ip, configured: false })
}

fn assigned_to_up_interface(ip: IpAddr) -> bool {
    let mut addrs = std::ptr::null_mut();
    // SAFETY: only non-null addresses of the corresponding sockaddr family are
    // read; the list and its addresses remain owned by getifaddrs until freed.
    unsafe {
        if libc::getifaddrs(&mut addrs) != 0 {
            return false;
        }
        let mut cursor = addrs;
        let mut found = false;
        while let Some(entry) = cursor.as_ref() {
            if entry.ifa_flags & (libc::IFF_UP as libc::c_uint) != 0
                && let Some(addr) = entry.ifa_addr.as_ref()
            {
                let assigned = match (addr.sa_family as libc::c_int, ip) {
                    (libc::AF_INET, IpAddr::V4(ip)) => {
                        let addr = &*entry.ifa_addr.cast::<libc::sockaddr_in>();
                        Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes()) == ip
                    }
                    (libc::AF_INET6, IpAddr::V6(ip)) => {
                        let addr = &*entry.ifa_addr.cast::<libc::sockaddr_in6>();
                        Ipv6Addr::from(addr.sin6_addr.s6_addr) == ip
                    }
                    _ => false,
                };
                if assigned {
                    found = true;
                    break;
                }
            }
            cursor = entry.ifa_next;
        }
        libc::freeifaddrs(addrs);
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_requires_a_usable_address_assigned_to_an_up_interface() {
        let v4 = "8.8.4.4".parse().unwrap();
        let v6 = "2606:4700::1111".parse().unwrap();
        let assigned = |ip| ip == v4 || ip == v6;
        for (ip, ipv6) in [(v4, false), (v6, true)] {
            assert_eq!(direct_address(ip, ipv6, assigned), Some(OpenvpnReachableAddress { ip, configured: false }));
            assert!(direct_address(ip, !ipv6, assigned).is_none());
        }
        assert!(direct_address("1.1.1.1".parse().unwrap(), false, assigned).is_none());
        for address in ["0.0.0.0", "127.0.0.1", "224.0.0.1", "169.254.0.1", "192.168.0.1", "100.64.0.1", "192.0.2.42", "::", "fc00::1", "fe80::1", "2001:db8::42", "::ffff:8.8.4.4"] {
            let ip: IpAddr = address.parse().unwrap();
            assert!(direct_address(ip, ip.is_ipv6(), |_| true).is_none(), "{ip}");
        }
    }

    #[tokio::test]
    async fn failed_explicit_resolution_never_uses_stun_for_that_family() {
        let directory = tempfile::tempdir().unwrap();
        let daemon = Daemon::new(crate::config::ClientConfig {
            data_dir: directory.path().to_owned(),
            ..Default::default()
        }).await.unwrap();
        assert!(daemon.openvpn_family(Some("2001:db8::42"), false).await.is_none());
        assert!(daemon.tasks.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn configured_hostname_selects_the_requested_family() {
        for (hostname, ipv6) in [("192.0.2.42", false), ("2001:db8::42", true)] {
            assert_eq!(resolve_configured(hostname, 1194, ipv6).await.unwrap().ip(), hostname.parse::<IpAddr>().unwrap());
            assert!(resolve_configured(hostname, 1194, !ipv6).await.is_err());
        }
        assert!(resolve_configured("::", 1194, true).await.is_err());
    }

    #[test]
    fn stun_cache_coalesces_probes_and_expires_even_after_refresh_failure() {
        let now = Instant::now();
        let ip = "192.0.2.42".parse().unwrap();
        let mut entry = StunEntry::default();
        assert_eq!(entry.poll(now), (None, true));
        assert_eq!(entry.poll(now), (None, false));
        entry.complete(now, Some(ip));
        assert_eq!(entry.poll(now + STUN_REFRESH - Duration::from_secs(1)), (Some(ip), false));
        let refresh = now + STUN_REFRESH;
        assert_eq!(entry.poll(refresh), (Some(ip), true));
        entry.complete(refresh, None);
        assert_eq!(entry.poll(now + STUN_TTL), (None, false));
        assert_eq!(entry.poll(refresh + STUN_RETRY), (None, true));
    }
}
