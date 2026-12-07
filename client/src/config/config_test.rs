use super::*;

#[test]
fn test_port_range() {
    let range = PortRange::new(1000, 2000).unwrap();
    assert!(range.contains(1500));
    assert!(!range.contains(500));
    assert!(!range.contains(2000));
}

#[test]
fn test_default_config() {
    let config = ClientConfig::default();
    assert_eq!(config.daemon_socket, PathBuf::from("/run/cat4igp-client.sock"));
    assert!(config.tunnel_protocols.wireguard);
    assert_eq!(config.public_hostname_ipv4, None);
    assert_eq!(config.public_hostname_ipv6, None);
}

#[test]
fn tcp_port_range_inherits_custom_udp_range_and_can_override_it() {
    let legacy = include_str!("../../../packaging/client.toml").replace("min = 51820", "min = 41000").replace("max = 52000", "max = 41100");
    let config: ClientConfig = toml::from_str(&legacy).unwrap();
    assert_eq!(config.tcp_port_range, TcpPortRange { min: 41000, max: 41100 });
    let config: ClientConfig = toml::from_str(&format!("{legacy}\n[tcp_port_range]\nmin = 65535\nmax = 65536\n")).unwrap();
    assert_eq!((config.port_range.min, config.port_range.max), (41000, 41100));
    assert!(config.tcp_port_range.contains(65535));
    assert_eq!(ClientConfig::from_json(&config.to_json().unwrap()).unwrap().tcp_port_range, config.tcp_port_range);
    for (min, max) in [(0, 10), (1234, 1234), (1234, 1233), (65535, 65537)] {
        assert!(toml::from_str::<ClientConfig>(&format!("{legacy}\n[tcp_port_range]\nmin = {min}\nmax = {max}\n")).is_err());
    }
}

#[test]
fn l2tp_requires_explicit_opt_in() {
    let default = ClientConfig::default();
    assert!(!default.tunnel_protocols.l2tp);
    assert!(!default.allow_insecure_l2tp);
    assert!(!default.l2tp_v2_userspace);
    let mut config = toml::to_string(&default).unwrap();
    config = config.replace("\nl2tp = false", "\nl2tp = true");
    let parsed: ClientConfig = toml::from_str(&config).unwrap();
    assert!(parsed.tunnel_protocols.l2tp);
    assert!(!parsed.allow_insecure_l2tp);
    let userspace: ClientConfig = toml::from_str(&config.replace("l2tp_v2_userspace = false", "l2tp_v2_userspace = true")).unwrap();
    assert!(userspace.l2tp_v2_userspace);
}

#[test]
fn packaged_configs_parse() {
    for (sample, data_dir) in [
        (
            include_str!("../../../packaging/client.toml"),
            "/var/lib/cat4igp-client",
        ),
        (
            include_str!("../../../packaging/openwrt/files/client.toml"),
            "/etc/cat4igp/state",
        ),
    ] {
        let config: ClientConfig = toml::from_str(sample).unwrap();
        assert_eq!(
            config.daemon_socket,
            PathBuf::from("/run/cat4igp-client.sock")
        );
        assert_eq!(config.data_dir, PathBuf::from(data_dir));
        assert!(config.tunnel_protocols.wireguard);
        assert!(PortRange::new(config.port_range.min, config.port_range.max).is_ok());
    }
}

#[test]
fn registration_material_is_not_client_configuration() {
    let config = ClientConfig::default();
    let toml = toml::to_string_pretty(&config).unwrap();
    let json = config.to_json().unwrap();
    for text in [&toml, &json] {
        assert!(!text.contains("control_bootstrap_addresses"));
        assert!(!text.contains("control_private_network_key"));
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("client.toml");
    for field in [
        "control_bootstrap_addresses = [\"secret-address\"]",
        "control_private_network_key = \"secret-key\"",
    ] {
        let source = format!("{field}\n{toml}");
        std::fs::write(&path, &source).unwrap();
        let error = ClientConfig::from_file(&path).unwrap_err().to_string();
        assert!(error.contains("legacy control"));
        assert!(!error.contains("secret-"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        assert!(toml::from_str::<ClientConfig>(&source).is_err());
    }
    for field in ["control_bootstrap_addresses", "control_private_network_key"] {
        let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
        value[field] = serde_json::json!("secret-value");
        let error = ClientConfig::from_json(&value.to_string()).unwrap_err().to_string();
        assert!(error.contains("legacy control"));
        assert!(!error.contains("secret-value"));
    }
    let unknown = format!("future_setting = true\n{toml}");
    assert!(toml::from_str::<ClientConfig>(&unknown).is_ok());
}

#[test]
fn openvpn_identity_paths_are_optional_only_as_a_pair() {
    let source = toml::to_string(&ClientConfig { openvpn: None, ..Default::default() }).unwrap();
    let migrated = toml::from_str::<ClientConfig>(&source).unwrap();
    assert_eq!(migrated.openvpn, ClientConfig::default().openvpn);
    let source = format!("{source}\n[openvpn]\n");
    let automatic = toml::from_str::<ClientConfig>(&source).unwrap().openvpn.unwrap();
    assert!(automatic.enabled);
    assert_eq!((automatic.certificate, automatic.private_key), (None, None));
    let disabled = toml::from_str::<ClientConfig>(&format!("{source}enabled = false")).unwrap();
    assert!(!disabled.openvpn.unwrap().enabled);
    for partial in ["certificate = '/tmp/cert.pem'", "private_key = '/tmp/key.pem'"] {
        assert!(toml::from_str::<ClientConfig>(&format!("{source}{partial}")).is_err());
    }
    let manual = toml::from_str::<ClientConfig>(&format!("{source}certificate = '/tmp/cert.pem'\nprivate_key = '/tmp/key.pem'")).unwrap().openvpn.unwrap();
    assert_eq!(manual.certificate.as_deref(), Some(Path::new("/tmp/cert.pem")));
    assert_eq!(manual.private_key.as_deref(), Some(Path::new("/tmp/key.pem")));
}
