use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{fmt, net::{IpAddr, Ipv4Addr, SocketAddr}, str::FromStr};

/// SHA-256 fingerprint of a peer's leaf certificate, not of its public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenvpnFingerprint(pub [u8; 32]);

impl FromStr for OpenvpnFingerprint {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        const INVALID: &str = "expected a SHA-256 certificate fingerprint (32 hex bytes)";
        let mut bytes = [0; 32];
        let stride = match text.len() { 64 => 2, 95 => 3, _ => return Err(INVALID) };
        for (index, byte) in bytes.iter_mut().enumerate() {
            let offset = index * stride;
            if stride == 3 && index > 0 && text.as_bytes()[offset - 1] != b':' { return Err(INVALID); }
            let digits = text.get(offset..offset + 2).ok_or(INVALID)?;
            if !digits.bytes().all(|digit| digit.is_ascii_hexdigit()) { return Err(INVALID); }
            *byte = u8::from_str_radix(digits, 16).map_err(|_| INVALID)?;
        }
        Ok(Self(bytes))
    }
}

impl fmt::Display for OpenvpnFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, byte) in self.0.iter().enumerate() {
            if i != 0 { f.write_str(":")?; }
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl Serialize for OpenvpnFingerprint {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for OpenvpnFingerprint {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?.parse().map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenvpnDevice { Tun, Tap }

/// Keep numeric endpoints in their original socket-address representation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenvpnEndpoint {
    Ip(SocketAddr),
    Dns { hostname: String, port: u16 },
}

fn valid_hostname(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    name.len() <= 253 && name.split('.').all(|label| {
        !label.is_empty() && label.len() <= 63
            && label.as_bytes()[0].is_ascii_alphanumeric()
            && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) && name.bytes().any(|b| b.is_ascii_alphabetic())
}

impl FromStr for OpenvpnEndpoint {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if let Ok(addr) = text.parse() { return Ok(Self::Ip(addr)); }
        let (hostname, port) = text.rsplit_once(':').ok_or("expected OpenVPN hostname and TCP port")?;
        if !valid_hostname(hostname) { return Err("invalid OpenVPN DNS hostname"); }
        let port = port.parse::<u16>().ok().filter(|&port| port != 0).ok_or("invalid OpenVPN TCP port")?;
        Ok(Self::Dns { hostname: hostname.into(), port })
    }
}

impl fmt::Display for OpenvpnEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(addr) => addr.fmt(f),
            Self::Dns { hostname, port } => write!(f, "{hostname}:{port}"),
        }
    }
}

impl Serialize for OpenvpnEndpoint {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for OpenvpnEndpoint {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?.parse().map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "role", rename_all = "snake_case", deny_unknown_fields)]
pub enum OpenvpnTransport {
    Listener { bind: SocketAddr },
    Dialer { remote: SocketAddr },
    DnsDialer { hostname: String, port: u16, ipv6: bool },
}

pub const OPENVPN_DEFAULT_MTU: u16 = 1500;
pub const OPENVPN_MTU_RANGE: std::ops::RangeInclusive<u16> = 1280..=9000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenvpnTunnelInfo {
    pub tunnel_id: i32,
    pub peer_node_id: i32,
    pub transport: OpenvpnTransport,
    pub device: OpenvpnDevice,
    pub local_address: Ipv4Addr,
    pub peer_address: Ipv4Addr,
    pub peer_fingerprint: OpenvpnFingerprint,
    pub mtu: u16,
}

impl OpenvpnTunnelInfo {
    pub fn validate(&self) -> Result<(), &'static str> {
        fn ipv4_unicast(ip: Ipv4Addr) -> bool { (1..240).contains(&ip.octets()[0]) }
        let endpoint = match &self.transport {
            OpenvpnTransport::Listener { bind } => Some((*bind, true)),
            OpenvpnTransport::Dialer { remote } => Some((*remote, false)),
            OpenvpnTransport::DnsDialer { hostname, port, .. } => {
                if !valid_hostname(hostname) || *port == 0 { return Err("invalid OpenVPN DNS endpoint"); }
                None
            }
        };
        if let Some((endpoint, listener)) = endpoint {
            let valid_ip = match endpoint.ip() {
                ip if listener && ip.is_unspecified() => true,
                IpAddr::V4(ip) => ipv4_unicast(ip),
                IpAddr::V6(ip) => !ip.is_unspecified() && !ip.is_multicast() && ip.to_ipv4_mapped().is_none(),
            };
            if endpoint.port() == 0 || !valid_ip || matches!(endpoint, SocketAddr::V6(addr) if addr.scope_id() != 0 || addr.flowinfo() != 0) {
                return Err("invalid OpenVPN TCP endpoint");
            }
        }
        if self.tunnel_id <= 0 || self.peer_node_id <= 0 {
            return Err("invalid OpenVPN tunnel or peer ID");
        }
        if !OPENVPN_MTU_RANGE.contains(&self.mtu) {
            return Err("OpenVPN MTU must be between 1280 and 9000");
        }
        if !ipv4_unicast(self.local_address) || !ipv4_unicast(self.peer_address)
            || u32::from(self.local_address) ^ u32::from(self.peer_address) != 1 {
            return Err("OpenVPN link addresses must be the two hosts of an IPv4 /31");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openvpn_fingerprint_accepts_openssl_or_plain_hex() {
        let fingerprint = OpenvpnFingerprint([0xab; 32]);
        assert_eq!("AB".repeat(32).parse(), Ok(fingerprint));
        assert_eq!(fingerprint.to_string().parse(), Ok(fingerprint));
        assert_eq!(serde_json::from_str::<OpenvpnFingerprint>(&serde_json::to_string(&fingerprint).unwrap()).unwrap(), fingerprint);
        for invalid in ["AA:".repeat(32), "+a".repeat(32), "é".repeat(32), fingerprint.to_string().replace(':', "-")] {
            assert!(invalid.parse::<OpenvpnFingerprint>().is_err());
        }
    }

    #[test]
    fn openvpn_endpoint_strings_round_trip_literals_and_dns() {
        for endpoint in ["192.0.2.1:1194", "[2001:db8::1]:1194", "vpn.example.com:443", "vpn.example.com.:443"] {
            let value = endpoint.parse::<OpenvpnEndpoint>().unwrap();
            assert_eq!(value.to_string(), endpoint);
            assert_eq!(serde_json::to_string(&value).unwrap(), format!("\"{endpoint}\""));
        }
        for bad in ["--config:443", "vpn..local:443", "https://vpn.local:443", "vpn.local:0", "[fe80::1%eth0]:443", "vpn local:443"] {
            assert!(bad.parse::<OpenvpnEndpoint>().is_err(), "{bad}");
        }
    }

    #[test]
    fn openvpn_requires_connectable_address_and_point_to_point_pair() {
        let mut info = OpenvpnTunnelInfo {
            tunnel_id: 1, peer_node_id: 2, transport: OpenvpnTransport::Listener { bind: "[::]:1194".parse().unwrap() },
            device: OpenvpnDevice::Tap, local_address: "198.18.0.0".parse().unwrap(), peer_address: "198.18.0.1".parse().unwrap(),
            peer_fingerprint: OpenvpnFingerprint([7; 32]), mtu: 1500,
        };
        assert!(info.validate().is_ok());
        info.transport = OpenvpnTransport::Dialer { remote: "[::]:1194".parse().unwrap() };
        assert!(info.validate().unwrap_err().contains("TCP endpoint"));
        info.transport = OpenvpnTransport::Dialer { remote: "[2001:db8::5]:1194".parse().unwrap() };
        info.peer_address = "198.18.0.2".parse().unwrap();
        assert!(info.validate().unwrap_err().contains("/31"));
    }
}
