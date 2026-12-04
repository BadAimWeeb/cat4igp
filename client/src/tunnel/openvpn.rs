//! Linux direct OpenVPN backend: one paired TCP p2p process per tunnel.
//!
//! Safety properties:
//! - argv only (never `--config`), every option from a fixed allowlist and every
//!   value validated so it cannot be read as another option or an inline block;
//! - mutual SHA-256 leaf pins (`--peer-fingerprint`, OpenVPN >= 2.6), no CA;
//! - `--script-security 0` and no `--ifconfig`: the daemon assigns the /31 pair,
//!   MTU and link state itself over netlink for both TUN and TAP;
//! - the child dies with the daemon (`PR_SET_PDEATHSIG`, `kill_on_drop`), and the
//!   kernel removes its non-persistent TUN/TAP device when the process exits.
use cat4igp_shared::control::{OpenvpnDevice, OpenvpnFingerprint, OpenvpnTransport, OpenvpnTunnelInfo};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::{
    ffi::{CString, OsString},
    io,
    net::IpAddr,
    os::unix::{fs::MetadataExt, process::CommandExt},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}},
    time::Duration,
};
use tokio::{io::AsyncBufReadExt, process::Command, sync::oneshot, task::JoinHandle};

pub(crate) mod identity;

/// Oldest release with `--peer-fingerprint`.
pub const MINIMUM_VERSION: (u32, u32) = (2, 6);
const MATERIAL_LIMIT: u64 = 64 * 1024;

fn invalid(message: impl Into<String>) -> io::Error { io::Error::new(io::ErrorKind::InvalidInput, message.into()) }

/// Shared validation plus client-local hardening; returns the device name.
pub fn validate(info: &OpenvpnTunnelInfo) -> io::Result<String> {
    info.validate().map_err(invalid)?;
    if info.local_address.is_loopback() || info.local_address.is_multicast() || info.peer_address.is_multicast() {
        return Err(invalid("OpenVPN link addresses must not be loopback or multicast"));
    }
    if let OpenvpnTransport::Listener { bind } = &info.transport {
        if bind.ip().is_multicast() || matches!(bind.ip(), IpAddr::V4(ip) if ip.is_broadcast()) {
            return Err(invalid("invalid OpenVPN listener bind address"));
        }
    }
    Ok(interface_name(info.peer_node_id, info.tunnel_id, info.device))
}

/// `cat` + Crockford Base32 of: protocol 0 (5 bits), peer id (15 bits), TAP flag
/// (1 bit), 3 reserved bits and the full 32-bit tunnel id.
pub fn interface_name(peer_node_id: i32, tunnel_id: i32, device: OpenvpnDevice) -> String {
    let bits = (u64::from(peer_node_id as u32 & 0x7fff) << 36)
        | (u64::from(device == OpenvpnDevice::Tap) << 35)
        | u64::from(tunnel_id as u32);
    let encoded = base32::encode(base32::Alphabet::Crockford, &bits.to_be_bytes()[1..]);
    format!("cat{}", &encoded[..12])
}

fn pin_openvpn(pin: &OpenvpnFingerprint) -> String { pin.0.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":") }

fn sha256(data: &[u8]) -> [u8; 32] {
    let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256.tls13().expect("TLS 1.3 suite");
    suite.common.hash_provider.hash(data).as_ref().try_into().expect("SHA-256 output")
}

fn read_material(path: &Path, private: bool) -> io::Result<Vec<u8>> {
    use std::io::Read;
    if !path.is_absolute() { return Err(invalid(format!("OpenVPN material path must be absolute: {}", path.display()))); }
    let file = std::fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() { return Err(invalid(format!("OpenVPN material is not a regular file: {}", path.display()))); }
    if private {
        let euid = unsafe { libc::geteuid() };
        if metadata.mode() & 0o077 != 0 || (metadata.uid() != euid && metadata.uid() != 0) {
            return Err(invalid(format!("OpenVPN private key must be owner-only (0600) and owned by this user or root: {}", path.display())));
        }
    }
    let mut data = Vec::new();
    file.take(MATERIAL_LIMIT + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MATERIAL_LIMIT { return Err(invalid("OpenVPN material file too large")); }
    Ok(data)
}

/// Validates operator-supplied PEM material and returns the leaf certificate pin.
fn certificate_pin(certificate: &Path, private_key: &Path, generated: bool) -> io::Result<OpenvpnFingerprint> {
    let leaf = CertificateDer::from_pem_slice(&read_material(certificate, false)?)
        .map_err(|_| invalid("OpenVPN certificate must contain a PEM CERTIFICATE"))?;
    let key = PrivateKeyDer::from_pem_slice(&read_material(private_key, true)?)
        .map_err(|_| invalid("OpenVPN private key must be a PEM private key"))?;
    let pin = OpenvpnFingerprint(sha256(leaf.as_ref()));
    if generated {
        rustls::sign::CertifiedKey::from_der(vec![leaf], key, &rustls::crypto::aws_lc_rs::default_provider())
            .map_err(|error| invalid(format!("invalid saved OpenVPN certificate/key pair: {error}")))?;
    }
    Ok(pin)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capability {
    pub program: PathBuf,
    pub version: (u32, u32),
    /// Built with data-channel offload; we disable it for a uniform TUN/TAP path.
    pub dco: bool,
}

/// Parses the first `OpenVPN X.Y...` line of `openvpn --version`.
pub fn parse_version(output: &str) -> Option<((u32, u32), bool)> {
    let line = output.lines().find(|line| line.starts_with("OpenVPN "))?;
    let version = line.split_whitespace().nth(1)?;
    let mut parts = version.split(|c: char| !c.is_ascii_digit());
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some(((major, minor), line.contains("[DCO]")))
}

pub fn find_executable(name: &str, path: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    // Relative PATH entries would resolve against the daemon's working directory.
    std::env::split_paths(path?).filter(|dir| dir.is_absolute()).map(|dir| dir.join(name))
        .find(|candidate| std::fs::metadata(candidate).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0))
}

/// Locates and version-checks OpenVPN. Blocking, bounded to five seconds.
pub fn probe(path: Option<&std::ffi::OsStr>) -> Result<Capability, String> {
    if !Path::new("/dev/net/tun").exists() { return Err("/dev/net/tun is unavailable".into()); }
    let program = find_executable("openvpn", path).ok_or("openvpn executable not found in PATH")?;
    let mut child = std::process::Command::new(&program).arg("--version").env_clear()
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()
        .map_err(|e| format!("running openvpn --version: {e}"))?;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while child.try_wait().map_err(|e| e.to_string())?.is_none() {
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err("openvpn --version timed out".into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    // `openvpn --version` exits non-zero on some releases; judge by its output.
    let mut output = String::new();
    use std::io::Read;
    child.stdout.take().ok_or("missing openvpn output")?.take(16 * 1024).read_to_string(&mut output).map_err(|e| e.to_string())?;
    let (version, dco) = parse_version(&output).ok_or("unrecognized openvpn --version output")?;
    if version < MINIMUM_VERSION { return Err(format!("OpenVPN {}.{} is too old; 2.6 or newer is required", version.0, version.1)); }
    Ok(Capability { program, version, dco })
}

fn valid_interface(name: &str) -> bool {
    !name.is_empty() && name.len() < libc::IFNAMSIZ && name.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn material_argument(path: &Path) -> io::Result<OsString> {
    // Absolute paths can be neither options ("--...") nor OpenVPN's "[[INLINE]]".
    if !path.is_absolute() || path.as_os_str().as_encoded_bytes().iter().any(|b| matches!(b, 0 | b'\n' | b'\r')) {
        return Err(invalid("OpenVPN material path must be absolute and single-line"));
    }
    Ok(path.as_os_str().to_owned())
}

fn dialer_arguments(args: &mut Vec<String>, ipv6: bool, host: String, port: u16) {
    args.extend(["--proto".into(), if ipv6 { "tcp6-client" } else { "tcp4-client" }.into(),
        "--remote".into(), host, port.to_string(), "--nobind".into(),
        "--connect-retry".into(), "2".into(), "30".into(), "--tls-client".into()]);
}

/// Builds the complete argv after the program name.
pub fn arguments(info: &OpenvpnTunnelInfo, certificate: &Path, private_key: &Path, capability: &Capability) -> io::Result<Vec<OsString>> {
    let interface = validate(info)?;
    let mut args: Vec<String> = vec!["--dev".into(), interface, "--dev-type".into(),
        match info.device { OpenvpnDevice::Tun => "tun", OpenvpnDevice::Tap => "tap" }.into()];
    match &info.transport {
        OpenvpnTransport::Listener { bind } => {
            args.extend(["--proto".into(), if bind.is_ipv4() { "tcp4-server" } else { "tcp6-server" }.into()]);
            if bind.ip().is_unspecified() {
                // The wildcard selects only the family; keep IPv6 listeners IPv6-only.
                if bind.is_ipv6() { args.extend(["--bind".into(), "ipv6only".into()]); }
            } else {
                args.extend(["--local".into(), bind.ip().to_string()]);
            }
            args.extend(["--lport".into(), bind.port().to_string(), "--tls-server".into(), "--dh".into(), "none".into()]);
        }
        OpenvpnTransport::Dialer { remote } => {
            dialer_arguments(&mut args, remote.is_ipv6(), remote.ip().to_string(), remote.port());
        }
        OpenvpnTransport::DnsDialer { hostname, port, ipv6 } => {
            dialer_arguments(&mut args, *ipv6, hostname.clone(), *port);
        }
    }
    args.extend(["--peer-fingerprint".into(), pin_openvpn(&info.peer_fingerprint),
        "--tls-version-min".into(), "1.2".into(),
        "--data-ciphers".into(), "AES-256-GCM:CHACHA20-POLY1305".into(),
        "--tun-mtu".into(), info.mtu.to_string(),
        "--socket-flags".into(), "TCP_NODELAY".into(),
        "--ping".into(), "10".into(), "--ping-restart".into(), "60".into(), "--hand-window".into(), "20".into(),
        "--persist-tun".into(), "--persist-key".into(), "--script-security".into(), "0".into(),
        "--verb".into(), "3".into(), "--suppress-timestamps".into(), "--mute-replay-warnings".into()]);
    if capability.dco { args.push("--disable-dco".into()); }
    let mut args: Vec<OsString> = args.into_iter().map(OsString::from).collect();
    args.extend(["--cert".into(), material_argument(certificate)?, "--key".into(), material_argument(private_key)?]);
    Ok(args)
}

/// Close the race where the parent exits before the death signal is installed.
fn confine_to_parent(parent: libc::pid_t) -> io::Result<()> {
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) } == -1 { return Err(io::Error::last_os_error()); }
    if unsafe { libc::getppid() } != parent { return Err(io::Error::other("OpenVPN parent exited during spawn")); }
    Ok(())
}

pub fn interface_exists(interface: &str) -> bool {
    CString::new(interface).is_ok_and(|name| unsafe { libc::if_nametoindex(name.as_ptr()) } != 0)
}

#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// SIGTERM grace before SIGKILL.
    pub terminate: Duration,
    /// Wait for the kernel to remove the device after exit.
    pub release: Duration,
}

impl Default for Timing {
    fn default() -> Self { Self { terminate: Duration::from_secs(5), release: Duration::from_secs(3) } }
}

/// One supervised OpenVPN child that owns its interface name.
pub struct OpenvpnProcess {
    interface: String,
    timing: Timing,
    worker: Option<JoinHandle<()>>,
    shutdown: Option<oneshot::Sender<()>>,
    exited: Arc<Mutex<Option<String>>>,
    connected: Arc<AtomicBool>,
    ever_connected: Arc<AtomicBool>,
    started: tokio::time::Instant,
}

async fn supervise(mut child: tokio::process::Child, stopped: oneshot::Receiver<()>, exited: Arc<Mutex<Option<String>>>, terminate: Duration) {
    let status = tokio::select! {
        status = child.wait() => Some(status),
        _ = stopped => None, // explicit stop or the owner was dropped
    };
    let message = match status {
        Some(status) => format!("openvpn exited unexpectedly: {}", status.map_or_else(|e| e.to_string(), |s| s.to_string())),
        None => {
            // Signal only while the child is unreaped, so its PID cannot be reused.
            if let (Ok(None), Some(pid)) = (child.try_wait(), child.id()) { unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM); } }
            match tokio::time::timeout(terminate, child.wait()).await {
                Ok(Ok(_)) => "openvpn stopped".into(),
                Ok(Err(error)) => format!("waiting for openvpn: {error}"),
                Err(_) => match child.kill().await {
                    Ok(()) => "openvpn killed after SIGTERM timeout".into(),
                    Err(error) => format!("killing openvpn: {error}"),
                },
            }
        }
    };
    exited.lock().unwrap().get_or_insert(message);
}

impl OpenvpnProcess {
    /// Starts `program args`. Refuses an existing interface it would not own.
    pub fn start(program: &Path, interface: String, args: Vec<OsString>, timing: Timing) -> io::Result<Self> {
        if !valid_interface(&interface) { return Err(invalid("invalid OpenVPN interface name")); }
        if interface_exists(&interface) { return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("interface {interface} already exists"))); }
        let mut command = Command::new(program);
        command.args(args).env_clear().stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::inherit()).kill_on_drop(true);
        let parent = unsafe { libc::getpid() };
        unsafe {
            command.as_std_mut().pre_exec(move || {
                confine_to_parent(parent)?;
                if libc::setsid() == -1 { return Err(io::Error::last_os_error()); }
                Ok(())
            });
        }
        let mut child = command.spawn()?;
        let started = tokio::time::Instant::now();
        let connected = Arc::new(AtomicBool::new(false));
        let ever_connected = Arc::new(AtomicBool::new(false));
        if let Some(stdout) = child.stdout.take() {
            let (connected, ever_connected, name) = (connected.clone(), ever_connected.clone(), interface.clone());
            tokio::spawn(async move {
                let mut lines = tokio::io::BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if line.contains("Initialization Sequence Completed") {
                        ever_connected.store(true, Ordering::SeqCst);
                        connected.store(true, Ordering::SeqCst);
                    } else if line.contains("SIGUSR1") || line.contains("SIGTERM") { connected.store(false, Ordering::SeqCst); }
                    eprintln!("[openvpn {name}] {line}");
                }
                connected.store(false, Ordering::SeqCst);
            });
        }
        let (shutdown, stopped) = oneshot::channel();
        let exited = Arc::new(Mutex::new(None));
        let worker = tokio::spawn(supervise(child, stopped, exited.clone(), timing.terminate));
        Ok(Self { interface, timing, worker: Some(worker), shutdown: Some(shutdown), exited, connected, ever_connected, started })
    }

    /// Unexpected exit before `stop`; the tunnel must be recreated.
    pub fn failure(&self) -> Option<String> {
        if self.shutdown.is_none() { return None; }
        self.exited.lock().unwrap().clone()
    }

    pub fn is_connected(&self) -> bool { self.failure().is_none() && self.connected.load(Ordering::SeqCst) }

    pub(in crate) fn initial_connection_overdue(&self, now: tokio::time::Instant, timeout: Duration) -> bool {
        self.shutdown.is_some() && now.saturating_duration_since(self.started) >= timeout
            && !self.ever_connected.load(Ordering::SeqCst) && self.failure().is_none()
    }

    pub(crate) fn interface(&self) -> &str { &self.interface }

    /// Waits for the device created by this process to appear.
    pub async fn wait_for_interface(&self, timeout: Duration) -> io::Result<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(error) = self.failure() { return Err(io::Error::other(error)); }
            if interface_exists(&self.interface) { return Ok(()); }
            if tokio::time::Instant::now() >= deadline { return Err(io::Error::new(io::ErrorKind::TimedOut, "OpenVPN interface did not appear")); }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Idempotent. Succeeds once the process is reaped and its device is gone.
    pub async fn stop(&mut self) -> io::Result<()> {
        if let Some(shutdown) = self.shutdown.take() { let _ = shutdown.send(()); }
        if let Some(worker) = self.worker.as_mut() {
            let result = worker.await;
            self.worker = None;
            if let Err(error) = result { *self.exited.lock().unwrap() = Some(format!("OpenVPN supervisor failed: {error}")); }
        }
        let exited = self.exited.lock().unwrap().clone().unwrap_or_default();
        if exited.starts_with("killing openvpn") || exited.starts_with("waiting for openvpn") || exited.starts_with("OpenVPN supervisor") {
            return Err(io::Error::other(exited));
        }
        let deadline = tokio::time::Instant::now() + self.timing.release;
        while interface_exists(&self.interface) {
            if tokio::time::Instant::now() >= deadline {
                return Err(io::Error::other(format!("interface {} still present after OpenVPN exit", self.interface)));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok(())
    }
}

impl Drop for OpenvpnProcess {
    // The supervisor terminates the child when the stop channel closes.
    fn drop(&mut self) { if let Some(shutdown) = self.shutdown.take() { let _ = shutdown.send(()); } }
}

#[cfg(test)]
impl OpenvpnProcess {
    /// Simulates a device that outlives the process (e.g. "lo").
    pub(crate) fn set_interface_for_test(&mut self, interface: &str) { self.interface = interface.into(); }
}

#[cfg(test)]
#[path = "openvpn_test.rs"]
pub(crate) mod tests;
