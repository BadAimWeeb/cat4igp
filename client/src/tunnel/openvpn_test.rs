use super::*;

// Throwaway self-signed P-256 test material; never used outside these tests.
pub(crate) const CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBZDCCAQqgAwIBAgIUfrO/uHUZ/18Q6xSJZEVLug2Z95wwCgYIKoZIzj0EAwIw
FzEVMBMGA1UEAwwMY2F0NGlncC10ZXN0MCAXDTI2MTIwMzE3MjkxNVoYDzIxMjYx
MTA5MTcyOTE1WjAXMRUwEwYDVQQDDAxjYXQ0aWdwLXRlc3QwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAARbREY4jhDcQu9xORl8KvbtwcLpoTghkTi6spue8b/H06Fo
p7ztLZh+Y0mWd4ftHXp8o1jsBWGuPtqkegKGS+FDozIwMDAdBgNVHQ4EFgQUa53h
Tdgdo1urLSceC3Cy7PdaY+cwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNI
ADBFAiEAn3bMVhXxs3Pp+6ti+CumbiOKiDnJOxbcy0xOf0wPwMECIA5vkxftlR1u
pLAygCwtexsglBuW8S9QBeFx7rfN+LMB
-----END CERTIFICATE-----
";
pub(crate) const KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgDE9UC2RTafDdSdT0
rlwUMdB+e5tpV0isUy0KbXe3Ox+hRANCAARbREY4jhDcQu9xORl8KvbtwcLpoTgh
kTi6spue8b/H06Fop7ztLZh+Y0mWd4ftHXp8o1jsBWGuPtqkegKGS+FD
-----END PRIVATE KEY-----
";
// `openssl x509 -noout -fingerprint -sha256` of CERT.
pub(crate) const CERT_PIN: &str = "B9:D6:1F:A5:4A:B6:B9:6F:06:1E:3E:AB:83:F7:28:B7:5C:FF:BD:6E:46:AC:A0:3B:B9:79:9F:02:B5:D0:C0:EA";

use std::net::Ipv4Addr;

pub(crate) fn spec(transport: OpenvpnTransport, device: OpenvpnDevice) -> OpenvpnTunnelInfo {
    OpenvpnTunnelInfo {
        tunnel_id: 7, peer_node_id: 3, device, transport,
        local_address: Ipv4Addr::new(169, 254, 80, 0), peer_address: Ipv4Addr::new(169, 254, 80, 1),
        mtu: 1400, peer_fingerprint: CERT_PIN.parse().unwrap(),
    }
}

fn capability(dco: bool) -> Capability { Capability { program: "/usr/sbin/openvpn".into(), version: (2, 6), dco } }

pub(crate) fn listener(bind: &str) -> OpenvpnTransport {
    let ip: IpAddr = bind.parse().unwrap();
    OpenvpnTransport::Listener { bind: (ip, 1194).into() }
}

pub(crate) fn dialer(remote: &str) -> OpenvpnTransport { OpenvpnTransport::Dialer { remote: remote.parse().unwrap() } }

fn args(spec: &OpenvpnTunnelInfo, dco: bool) -> io::Result<Vec<String>> {
    arguments(spec, Path::new("/etc/cat4igp/openvpn.crt"), Path::new("/etc/cat4igp/openvpn.key"), &capability(dco))
        .map(|args| args.into_iter().map(|a| a.into_string().unwrap()).collect())
}

fn has(args: &[String], expected: &[&str]) -> bool { args.windows(expected.len()).any(|w| w == expected) }

const OPTIONS: &[&str] = &["--dev", "--dev-type", "--proto", "--bind", "--local", "--lport", "--tls-server", "--dh",
    "--remote", "--nobind", "--connect-retry", "--tls-client", "--peer-fingerprint", "--tls-version-min", "--data-ciphers",
    "--tun-mtu", "--socket-flags", "--ping", "--ping-restart", "--hand-window", "--persist-tun", "--persist-key",
    "--script-security", "--verb", "--suppress-timestamps", "--mute-replay-warnings", "--disable-dco", "--cert", "--key"];

#[test]
fn arguments_use_only_allowlisted_options_and_inert_values() {
    let roles = [listener("0.0.0.0"), listener("::"), listener("192.0.2.1"), listener("2001:db8::1"),
        dialer("192.0.2.2:443"), dialer("[2001:db8::2]:443")];
    for role in roles {
        for layer in [OpenvpnDevice::Tun, OpenvpnDevice::Tap] {
            for dco in [false, true] {
                let args = args(&spec(role.clone(), layer), dco).unwrap();
                for arg in &args {
                    assert!(!arg.contains(['\0', '\n', '\r']) && !arg.contains("[[INLINE]]"), "{arg}");
                    if arg.starts_with('-') { assert!(OPTIONS.contains(&arg.as_str()), "unexpected option {arg}"); }
                }
                assert!(!args.iter().any(|a| matches!(a.as_str(), "--config" | "--up" | "--down" | "--ifconfig" | "--route" | "--daemon")));
                assert!(has(&args, &["--script-security", "0"]));
                assert!(has(&args, &["--dev-type", if layer == OpenvpnDevice::Tap { "tap" } else { "tun" }]));
                assert!(has(&args, &["--peer-fingerprint", CERT_PIN]));
                assert_eq!(args.contains(&"--disable-dco".to_string()), dco);
            }
        }
    }
}

#[test]
fn listener_and_dialer_select_family_and_tls_role() {
    let wildcard = args(&spec(listener("0.0.0.0"), OpenvpnDevice::Tun), false).unwrap();
    assert!(has(&wildcard, &["--proto", "tcp4-server"]) && has(&wildcard, &["--lport", "1194", "--tls-server", "--dh", "none"]));
    assert!(!wildcard.contains(&"--local".into()) && !wildcard.contains(&"--bind".into()));
    let v6 = args(&spec(listener("::"), OpenvpnDevice::Tap), false).unwrap();
    assert!(has(&v6, &["--proto", "tcp6-server", "--bind", "ipv6only"]) && !v6.contains(&"--local".into()));
    let unicast = args(&spec(listener("2001:db8::1"), OpenvpnDevice::Tun), false).unwrap();
    assert!(has(&unicast, &["--proto", "tcp6-server", "--local", "2001:db8::1", "--lport", "1194"]));
    let dialer = args(&spec(dialer("[2001:db8::2]:8443"), OpenvpnDevice::Tun), false).unwrap();
    assert!(has(&dialer, &["--proto", "tcp6-client", "--remote", "2001:db8::2", "8443", "--nobind"]) && dialer.contains(&"--tls-client".into()));
    assert!(!dialer.contains(&"--tls-server".into()) && !dialer.contains(&"--lport".into()));
    let dns = OpenvpnTransport::DnsDialer { hostname: "vpn.example.com".into(), port: 8443, ipv6: true };
    assert!(has(&args(&spec(dns, OpenvpnDevice::Tun), false).unwrap(), &["--proto", "tcp6-client", "--remote", "vpn.example.com", "8443", "--nobind"]));
}

#[test]
fn arguments_reject_unsafe_material_paths_and_interfaces() {
    let spec = spec(listener("0.0.0.0"), OpenvpnDevice::Tun);
    for path in ["relative.crt", "--config", "[[INLINE]]", "/etc/a\nb", ""] {
        assert!(arguments(&spec, Path::new(path), Path::new("/k"), &capability(false)).is_err(), "{path:?}");
        assert!(arguments(&spec, Path::new("/c"), Path::new(path), &capability(false)).is_err(), "{path:?}");
    }
    for name in ["", "--dev", "cat0-abc", "cat0abcdefghijkl", "a b"] {
        assert!(!valid_interface(name), "{name:?}");
        assert!(OpenvpnProcess::start(Path::new("/bin/true"), name.into(), vec![], fast()).is_err(), "{name:?}");
    }
}

#[test]
fn spec_requires_adjacent_pair_mtu_ports_and_unicast() {
    let valid = spec(listener("0.0.0.0"), OpenvpnDevice::Tap);
    validate(&valid).unwrap();
    let mut jumbo = valid.clone();
    jumbo.mtu = 9000;
    assert!(has(&args(&jumbo, false).unwrap(), &["--tun-mtu", "9000"]));
    let mut swapped = valid.clone();
    (swapped.local_address, swapped.peer_address) = (valid.peer_address, valid.local_address);
    validate(&swapped).unwrap();
    let cases: Vec<Box<dyn Fn(&mut OpenvpnTunnelInfo)>> = vec![
        Box::new(|s| s.peer_address = Ipv4Addr::new(169, 254, 80, 2)),
        Box::new(|s| { s.local_address = Ipv4Addr::new(169, 254, 80, 1); s.peer_address = Ipv4Addr::new(169, 254, 80, 2); }),
        Box::new(|s| { s.local_address = Ipv4Addr::new(224, 0, 0, 0); s.peer_address = Ipv4Addr::new(224, 0, 0, 1); }),
        Box::new(|s| { s.local_address = Ipv4Addr::new(127, 0, 0, 0); s.peer_address = Ipv4Addr::new(127, 0, 0, 1); }),
        Box::new(|s| s.mtu = 1279), Box::new(|s| s.mtu = 9001),
        Box::new(|s| s.tunnel_id = 0), Box::new(|s| s.peer_node_id = -1),
        Box::new(|s| s.transport = OpenvpnTransport::Listener { bind: "0.0.0.0:0".parse().unwrap() }),
        Box::new(|s| s.transport = OpenvpnTransport::Listener { bind: "[ff02::1]:1".parse().unwrap() }),
        Box::new(|s| s.transport = dialer("0.0.0.0:1194")),
        Box::new(|s| s.transport = dialer("192.0.2.1:0")),
        Box::new(|s| s.transport = dialer("[ff02::1]:1194")),
        Box::new(|s| s.transport = OpenvpnTransport::DnsDialer { hostname: "--config".into(), port: 1194, ipv6: false }),
    ];
    for (index, mutate) in cases.iter().enumerate() {
        let mut spec = valid.clone();
        mutate(&mut spec);
        assert!(validate(&spec).is_err(), "case {index} accepted");
        assert!(arguments(&spec, Path::new("/c"), Path::new("/k"), &capability(false)).is_err(), "case {index}");
    }
}

#[test]
fn openvpn_receives_uppercase_colon_pin() {
    assert_eq!(pin_openvpn(&CERT_PIN.to_lowercase().parse().unwrap()), CERT_PIN);
}

#[test]
fn interface_names_follow_the_openvpn_convention() {
    let tun = interface_name(3, 7, OpenvpnDevice::Tun);
    assert!(tun.starts_with("cat0") && tun.len() == 15, "{tun}");
    assert!(tun.len() < libc::IFNAMSIZ && valid_interface(&tun));
    assert_ne!(tun, interface_name(3, 7, OpenvpnDevice::Tap));
    assert_ne!(tun, interface_name(3, 7 + (1 << 16), OpenvpnDevice::Tun));
    assert_ne!(tun, interface_name(4, 7, OpenvpnDevice::Tun));
    assert_eq!(interface_name(i32::MAX, i32::MAX, OpenvpnDevice::Tap).len(), 15);
}

#[test]
fn version_probe_parsing() {
    let out = "OpenVPN 2.6.12 x86_64-pc-linux-gnu [SSL (OpenSSL)] [LZO] [LZ4] [EPOLL] [PKCS11] [MH/PKTINFO] [AEAD] [DCO]\nlibrary versions: OpenSSL 3.0.15\n";
    assert_eq!(parse_version(out), Some(((2, 6), true)));
    assert_eq!(parse_version("OpenVPN 2.7_rc2 x86_64 [SSL]"), Some(((2, 7), false)));
    assert_eq!(parse_version("OpenVPN 2.5.9 x86_64"), Some(((2, 5), false)));
    assert!(parse_version("OpenVPN 2.5.9").unwrap().0 < MINIMUM_VERSION);
    assert_eq!(parse_version("openvpn: unknown"), None);
    assert_eq!(parse_version("OpenVPN x.y"), None);
}

#[test]
fn certificate_material_is_pinned_and_key_permissions_enforced() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
    std::fs::write(&cert, CERT).unwrap();
    std::fs::write(&key, KEY).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert!(certificate_pin(&cert, &key, false).unwrap_err().to_string().contains("owner-only"));
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(certificate_pin(&cert, &key, false).unwrap(), CERT_PIN.parse().unwrap());
    assert!(certificate_pin(&key, &key, false).is_err(), "a key is not a certificate");
    assert!(certificate_pin(&cert, &cert, false).is_err(), "a certificate is not a key");
    assert!(certificate_pin(Path::new("cert.pem"), &key, false).is_err(), "relative path");
    assert!(certificate_pin(dir.path(), &key, false).is_err(), "directory");
}

#[test]
fn executable_lookup_ignores_relative_path_entries() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("openvpn");
    std::fs::write(&program, "").unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::env::join_paths([Path::new("relative"), dir.path()]).unwrap();
    assert_eq!(find_executable("openvpn", Some(&path)), Some(program.clone()));
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(find_executable("openvpn", Some(&path)), None);
    assert_eq!(find_executable("openvpn", None), None);
}

pub(crate) fn fast() -> Timing { Timing { terminate: Duration::from_millis(300), release: Duration::from_millis(100) } }

pub(crate) fn sh(script: &str) -> Vec<OsString> { vec!["-c".into(), script.into()] }

#[tokio::test]
async fn stop_terminates_and_is_idempotent() {
    let mut process = OpenvpnProcess::start(Path::new("/bin/sh"), "cat0lifecycle1".into(), sh("echo 'Initialization Sequence Completed'; exec sleep 60"), fast()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async { while !process.is_connected() { tokio::time::sleep(Duration::from_millis(10)).await; } }).await.unwrap();
    assert!(process.failure().is_none());
    assert!(!process.initial_connection_overdue(tokio::time::Instant::now(), Duration::ZERO));
    process.stop().await.unwrap();
    process.stop().await.unwrap();
    assert_eq!(process.exited.lock().unwrap().as_deref(), Some("openvpn stopped"));
    assert!(!process.is_connected());
}

#[tokio::test]
async fn stop_escalates_to_sigkill() {
    let mut process = OpenvpnProcess::start(Path::new("/bin/sh"), "cat0lifecycle2".into(), sh("trap '' TERM; echo ready; while :; do sleep 1; done"), fast()).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    process.stop().await.unwrap();
    assert_eq!(process.exited.lock().unwrap().as_deref(), Some("openvpn killed after SIGTERM timeout"));
}

#[tokio::test]
async fn unexpected_exit_is_reported_and_interface_wait_fails_fast() {
    let mut process = OpenvpnProcess::start(Path::new("/bin/sh"), "cat0lifecycle3".into(), sh("exit 3"), fast()).unwrap();
    let error = process.wait_for_interface(Duration::from_secs(5)).await.unwrap_err();
    assert!(error.to_string().contains("exited unexpectedly"), "{error}");
    assert!(process.failure().unwrap().contains("exited unexpectedly"));
    process.stop().await.unwrap();
    assert!(process.failure().is_none(), "stopped tunnels are not failures");
}

#[tokio::test]
async fn existing_interfaces_are_never_adopted_or_reported_clean() {
    assert_eq!(OpenvpnProcess::start(Path::new("/bin/true"), "lo".into(), vec![], fast()).err().unwrap().kind(), io::ErrorKind::AlreadyExists);
    // A process whose interface persists (here: simulated by "lo") fails cleanup.
    let mut process = OpenvpnProcess::start(Path::new("/bin/sh"), "cat0lifecycle4".into(), sh("exec sleep 60"), fast()).unwrap();
    process.interface = "lo".into();
    assert!(process.stop().await.unwrap_err().to_string().contains("still present"));
}

#[tokio::test]
async fn dropping_the_owner_terminates_the_child() {
    let process = OpenvpnProcess::start(Path::new("/bin/sh"), "cat0lifecycle5".into(), sh("exec sleep 60"), fast()).unwrap();
    let exited = process.exited.clone();
    drop(process);
    tokio::time::timeout(Duration::from_secs(5), async { while exited.lock().unwrap().is_none() { tokio::time::sleep(Duration::from_millis(10)).await; } }).await.unwrap();
    assert_eq!(exited.lock().unwrap().as_deref(), Some("openvpn stopped"));
}
