use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};
use std::{collections::BTreeSet, net::SocketAddr};

pub(super) enum Announcements {
    Auto(BTreeSet<SocketAddr>),
    Configured { endpoints: Vec<String>, addresses: Vec<Multiaddr> },
}

impl Announcements {
    pub(super) fn from_env(peer: PeerId) -> Result<Self, String> {
        let configured = match std::env::var("CONTROL_ADVERTISE_ENDPOINTS") {
            Ok(value) => Some(value),
            Err(std::env::VarError::NotPresent) => None,
            Err(_) => return Err("CONTROL_ADVERTISE_ENDPOINTS must be UTF-8".into()),
        };
        Self::parse(configured.as_deref(), peer)
    }

    fn parse(configured: Option<&str>, peer: PeerId) -> Result<Self, String> {
        let Some(configured) = configured else { return Ok(Self::Auto(BTreeSet::new())); };
        let configured = configured.trim();
        if configured.is_empty() || configured == "off" {
            return Ok(Self::Configured { endpoints: Vec::new(), addresses: Vec::new() });
        }
        let mut endpoints = Vec::new();
        for endpoint in configured.split(',').map(str::trim) {
            if !endpoints.iter().any(|value| value == endpoint) { endpoints.push(endpoint.to_owned()); }
        }
        let addresses = super::enrollment_bundle::addresses(&endpoints, peer)
            .map_err(|error| format!("CONTROL_ADVERTISE_ENDPOINTS: {error}"))?
            .into_iter().map(|address| {
                let mut address = address.parse::<Multiaddr>().map_err(|_| "invalid CONTROL_ADVERTISE_ENDPOINTS")?;
                address.pop(); // The swarm already knows its own peer ID.
                Ok::<_, &str>(address)
            }).collect::<Result<_, _>>()?;
        Ok(Self::Configured { endpoints, addresses })
    }

    pub(super) fn initial(&self) -> (&[String], &[Multiaddr]) {
        match self {
            Self::Auto(_) => (&[], &[]),
            Self::Configured { endpoints, addresses } => (endpoints, addresses),
        }
    }

    pub(super) fn update_listener(&mut self, addr: &Multiaddr, listening: bool) -> Option<Vec<String>> {
        let Self::Auto(listeners) = self else { return None; };
        let endpoint = public_listener(addr)?;
        let changed = if listening {
            listeners.len() < 16 && listeners.insert(endpoint)
        } else {
            listeners.remove(&endpoint)
        };
        changed.then(|| listeners.iter().map(ToString::to_string).collect())
    }
}

fn public_listener(address: &Multiaddr) -> Option<SocketAddr> {
    let mut parts = address.iter();
    let ip = match parts.next()? {
        Protocol::Ip4(ip) => ip.into(),
        Protocol::Ip6(ip) => ip.into(),
        _ => return None,
    };
    let Protocol::Tcp(port) = parts.next()? else { return None; };
    (port != 0 && parts.next().is_none() && cat4igp_shared::control::valid_openvpn_stun_ip(ip, ip.is_ipv6()))
        .then(|| SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_endpoint_auto_announces_only_public_tcp_listeners() {
        let mut policy = Announcements::parse(None, PeerId::random()).unwrap();
        for address in ["/ip4/127.0.0.1/tcp/9000", "/ip4/10.0.0.1/tcp/9000", "/ip4/0.0.0.0/tcp/9000",
            "/ip4/100.64.1.2/tcp/9000", "/ip6/fe80::1/tcp/9000", "/ip4/8.8.8.8/tcp/0", "/ip4/8.8.8.8/udp/9000"] {
            assert!(policy.update_listener(&address.parse().unwrap(), true).is_none());
        }
        let v4 = "/ip4/8.8.8.8/tcp/32100".parse().unwrap();
        let v6 = "/ip6/2606:4700::1/tcp/32101".parse().unwrap();
        assert_eq!(policy.update_listener(&v4, true).unwrap(), ["8.8.8.8:32100"]);
        assert_eq!(policy.update_listener(&v6, true).unwrap(), ["8.8.8.8:32100", "[2606:4700::1]:32101"]);
        assert!(policy.update_listener(&v6, true).is_none());
        assert_eq!(policy.update_listener(&v4, false).unwrap(), ["[2606:4700::1]:32101"]);
    }

    #[test]
    fn control_endpoint_override_and_disable_replace_auto_detection() {
        let peer = PeerId::random();
        let mut policy = Announcements::parse(Some("mesh.example:443, 192.168.1.2:9000, mesh.example:443"), peer).unwrap();
        assert_eq!(policy.initial().0, ["mesh.example:443", "192.168.1.2:9000"]);
        assert_eq!(policy.initial().1.iter().map(ToString::to_string).collect::<Vec<_>>(),
            ["/dns4/mesh.example/tcp/443", "/dns6/mesh.example/tcp/443", "/ip4/192.168.1.2/tcp/9000"]);
        let public = "/ip4/8.8.8.8/tcp/32100".parse().unwrap();
        assert!(policy.update_listener(&public, true).is_none());
        for disabled in ["off", ""] {
            let mut policy = Announcements::parse(Some(disabled), peer).unwrap();
            assert!(policy.initial().0.is_empty());
            assert!(policy.update_listener(&public, true).is_none());
        }
        for invalid in ["https://mesh.example:443", "example:0", "mesh.example:443,"] {
            assert!(Announcements::parse(Some(invalid), peer).is_err());
        }
    }
}
