use futures_util::StreamExt;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, mpsc};

use crate::config::ClientConfig;
use crate::config::ServerConfig;
use cat4igp_shared::{
    control::{ClientReport, ControlRequest, ControlResponse, MessageMeta, TopologySnapshot, TunnelAnswer},
    custom_type::WireguardAnswered,
};

pub mod client;
pub mod control;
mod control_relay;
mod openvpn_reachability;
mod openvpn_stun;
mod refresh;
mod topology_cache;
mod daemon_memory;
pub(crate) mod tunnel_progress;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use daemon_memory::l2tp_v2_policy;
pub mod protocol;

use protocol::{DaemonRequest, DaemonResponse, SharedSecret};
use tunnel_progress::{ProgressReason, TunnelProgressTracker};

/// Daemon state and management
pub struct Daemon {
    config: Arc<ClientConfig>,
    config_path: Option<PathBuf>,
    hostnames: Arc<Mutex<(Option<String>, Option<String>)>>,
    openvpn_stun: Arc<std::sync::Mutex<openvpn_reachability::StunCache>>,
    server_config: Arc<Mutex<Option<ServerConfig>>>,
    secret: SharedSecret,
    memory: Arc<daemon_memory::DaemonMemory>,
    // True after successful cached startup or acceptance of a live topology.
    // Held across all topology work so outage fallback cannot race a live update.
    control_sync: Arc<Mutex<bool>>,
    control_wake: Arc<tokio::sync::Notify>,
    control_plane: Arc<std::sync::Mutex<Option<control::ControlPlane>>>,
    refresh_state: Arc<Mutex<refresh::Store>>,
    last_controller_snapshot: Arc<std::sync::Mutex<Option<std::time::Instant>>>,
    tunnel_progress: Arc<std::sync::Mutex<TunnelProgressTracker>>,
    controller_version: Arc<std::sync::Mutex<Option<String>>>,
    server_features: Arc<std::sync::RwLock<Option<cat4igp_shared::control::FeatureSupport>>>,
    tasks: Arc<std::sync::Mutex<tokio::task::JoinSet<()>>>,
    stopping: Arc<tokio::sync::Notify>,
    stopped: Arc<std::sync::atomic::AtomicBool>,
}

// ponytail: advisory lock coordinates shipped daemons; the socket directory must be trusted.
struct RunGuard<'a> {
    daemon: &'a Daemon,
    _lock: std::fs::File,
    socket: Option<(u64, u64)>,
}

impl Drop for RunGuard<'_> {
    fn drop(&mut self) {
        use std::os::unix::fs::MetadataExt;
        let mut tasks = self.daemon.tasks.lock().unwrap();
        self.daemon
            .stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);
        tasks.abort_all();
        if let Some(plane) = self.daemon.control_plane.lock().unwrap().take() {
            plane.stop();
        }
        if let Some(identity) = self.socket {
            if std::fs::symlink_metadata(self.daemon.get_socket_path())
                .is_ok_and(|metadata| (metadata.dev(), metadata.ino()) == identity)
            {
                let _ = std::fs::remove_file(self.daemon.get_socket_path());
            }
        }
    }
}

/// IPC message envelope
#[derive(serde::Serialize, serde::Deserialize)]
struct IpcMessage {
    secret: String,
    request: DaemonRequest,
}

fn executable_in_path(name: &str, path: Option<&std::ffi::OsStr>) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.is_some_and(|path| std::env::split_paths(path).any(|dir| {
        std::fs::metadata(dir.join(name)).is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
    }))
}

fn persist_enrollment_rejection(config: &mut ServerConfig, data_dir: &std::path::Path, error: &str) -> io::Result<bool> {
    if error != "enrollment rejected" {
        return Ok(false);
    }
    let mut rejected = config.clone();
    rejected.invite_code.clear();
    rejected.save(data_dir)?;
    *config = rejected;
    Ok(true)
}

impl Daemon {
    fn feature_support(&self) -> cat4igp_shared::control::FeatureSupport {
        let wireguard = self.config.tunnel_protocols.wireguard;
        let linux = cfg!(target_os = "linux");
        let path = std::env::var_os("PATH");
        let l2tp = self.config.tunnel_protocols.l2tp && linux;
        let openvpn = self.memory.openvpn_fingerprint().map(|fingerprint| cat4igp_shared::control::OpenvpnSupport::Client { fingerprint });
        cat4igp_shared::control::FeatureSupport {
            wireguard, l2tp_v2: l2tp && executable_in_path("xl2tpd", path.as_deref()) && executable_in_path("pppd", path.as_deref()), l2tp_v3: l2tp,
            faketcp: wireguard && linux && executable_in_path("nft", path.as_deref()), fec: wireguard,
            refresh_proxy: wireguard, refresh_dual_link: wireguard && linux,
            wireguard_stats: wireguard,
            wireguard_extended_answers: wireguard,
            wireguard_port_rotation: wireguard && linux,
            openvpn,
            openvpn_reachability: None,
            openvpn_dns: openvpn.is_some(),
        }
    }


    /// Create a new daemon instance
    pub async fn new(config: ClientConfig) -> io::Result<Self> {
        Self::new_with_config_path(config, None).await
    }

    pub async fn new_with_config_path(
        config: ClientConfig,
        config_path: Option<PathBuf>,
    ) -> io::Result<Self> {
        // Load or create shared secret
        let secret = match SharedSecret::load(&config.data_dir) {
            Ok(s) => s,
            Err(_) => {
                let new_secret = SharedSecret::generate();
                let secret = SharedSecret { secret: new_secret };
                secret.save(&config.data_dir)?;
                secret
            }
        };
        #[cfg(target_os = "linux")]
        if let Some(openvpn) = config.openvpn.as_ref().filter(|openvpn| openvpn.enabled && openvpn.certificate.is_none()) {
            if let Err(error) = crate::tunnel::openvpn::identity::provision(openvpn, &config.data_dir) {
                eprintln!("[daemon] cannot provision OpenVPN identity: {error}");
            }
        }

        // Load server configuration if it exists and ensure local WireGuard keypair is persisted.
        let mut server_config = match ServerConfig::load(&config.data_dir) {
            Ok(config) => Some(config),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        if let Some(cfg) = server_config.as_mut() {
            cfg.ensure_wireguard_keypair()?;
            cfg.ensure_control_keypair()?;
            cfg.save(&config.data_dir)?;
        }

        let refresh_state = refresh::Store::load(&config.data_dir)?;
        let cfg_clone = config.clone();

        let daemon = Daemon {
            hostnames: Arc::new(Mutex::new((
                config.public_hostname_ipv4.clone(),
                config.public_hostname_ipv6.clone(),
            ))),
            openvpn_stun: Arc::default(),
            config: Arc::new(config),
            config_path,
            server_config: Arc::new(Mutex::new(server_config)),
            secret,
            memory: Arc::new(daemon_memory::DaemonMemory::new(cfg_clone)),
            control_sync: Arc::new(Mutex::new(false)),
            control_wake: Arc::new(tokio::sync::Notify::new()),
            control_plane: Arc::new(std::sync::Mutex::new(None)),
            last_controller_snapshot: Arc::new(std::sync::Mutex::new(None)),
            tunnel_progress: Arc::new(std::sync::Mutex::new(TunnelProgressTracker::default())),
            controller_version: Arc::new(std::sync::Mutex::new(None)),
            refresh_state: Arc::new(Mutex::new(refresh_state)),
            server_features: Arc::new(std::sync::RwLock::new(None)),
            tasks: Arc::new(std::sync::Mutex::new(tokio::task::JoinSet::new())),
            stopping: Arc::new(tokio::sync::Notify::new()),
            stopped: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        daemon.restore_rejected_candidate_ports().await.map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        Ok(daemon)
    }

    /// Handle a request from the CLI
    pub async fn handle_request(&self, req: DaemonRequest, auth_secret: &str) -> DaemonResponse {
        // Verify authentication
        if !self.secret.verify(auth_secret) {
            return DaemonResponse::Error("Authentication failed".to_string());
        }

        match req {
            DaemonRequest::Status => self.handle_status().await,
            DaemonRequest::Diagnostics => self.handle_diagnostics().await,
            DaemonRequest::RegisterBundle { bundle } => match ServerConfig::from_bundle(&bundle) {
                Ok(config) => self.register_config(Some(config)).await,
                Err(error) => DaemonResponse::Error(error),
            },
            DaemonRequest::ResumeEnrollment => self.register_config(None).await,
            DaemonRequest::Restart => self.handle_restart().await,
            DaemonRequest::Shutdown => self.handle_shutdown().await,
            DaemonRequest::GetConfig => self.handle_get_config().await,
            DaemonRequest::ModifyConfig {
                public_hostname_ipv4,
                public_hostname_ipv6,
            } => {
                self.handle_modify_config(public_hostname_ipv4, public_hostname_ipv6)
                    .await
            }
        }
    }

    async fn handle_status(&self) -> DaemonResponse {
        let (server_configured, node_key_present, enrolled) = {
            let server_config = self.server_config.lock().await;
            let server_configured = server_config.is_some();
            let node_key_present = server_config
                .as_ref()
                .is_some_and(|s| s.controller_peer_id.is_some());
            (server_configured, node_key_present, server_config.as_ref().is_some_and(|s| s.control_node_id.is_some()))
        };
        let poll_error = self.memory.get_last_poll_error().await;

        let snapshot_age = self.last_controller_snapshot.lock().unwrap().map(|at| at.elapsed().as_secs());
        let progress = self.tunnel_progress.lock().unwrap();
        DaemonResponse::Status {
            running: true,
            server_configured,
            node_key_present,
            controller_snapshot_age_seconds: snapshot_age,
            enrolled: Some(enrolled),
            tunnel_progress: progress.has_snapshot().then(|| progress.report(chrono::Utc::now().timestamp_millis())),
            message: poll_error,
        }
    }

    async fn handle_diagnostics(&self) -> DaemonResponse {
        let enrolled = self.server_config.lock().await.as_ref().is_some_and(|s| s.control_node_id.is_some());
        let snapshot_age = self.last_controller_snapshot.lock().unwrap().map(|at| at.elapsed().as_secs());
        let progress = self.tunnel_progress.lock().unwrap();
        DaemonResponse::Diagnostics {
            schema_version: 1,
            client_version: env!("CARGO_PKG_VERSION").into(),
            controller_version: self.controller_version.lock().unwrap().clone(),
            enrolled,
            controller_snapshot_age_seconds: snapshot_age,
            tunnel_progress: progress.has_snapshot().then(|| progress.report(chrono::Utc::now().timestamp_millis()).redacted()),
        }
    }

    fn observe_tunnel_answer(&self, tunnel_id: i32, reason: ProgressReason) {
        self.tunnel_progress.lock().unwrap().observe_local_reason(tunnel_id, Some(reason), chrono::Utc::now().timestamp_millis());
    }

    fn observe_tunnel_snapshot(&self, snapshot: &TopologySnapshot) {
        self.tunnel_progress.lock().unwrap().observe_snapshot(&snapshot.tunnels, chrono::Utc::now().timestamp_millis());
    }

    fn observe_handshakes(&self, stats: &[cat4igp_shared::control::WireguardStats]) {
        self.tunnel_progress.lock().unwrap().observe_handshakes(stats, chrono::Utc::now().timestamp_millis());
    }


    async fn register_config(&self, incoming: Option<ServerConfig>) -> DaemonResponse {
        let _registration = self.control_sync.lock().await;
        let pending = self.server_config.lock().await.clone();
        if pending.as_ref().is_some_and(|config| config.control_node_id.is_some()) {
            return DaemonResponse::Error(
                "Server already configured; refusing to overwrite enrollment".into(),
            );
        }
        let mut config = if let Some(config) = incoming {
            config
        } else if let Some(config) = pending.as_ref().filter(|config| !config.invite_code.is_empty()
            && config.controller_peer_id.is_some() && config.controller_signing_key.is_some()
            && config.control_private_network_key.is_some() && !config.control_bootstrap_addresses.is_empty()) {
            return self.finish_registration(config.clone()).await;
        } else {
            return DaemonResponse::Error("No resumable enrollment; supply a new bundle or link".into());
        };
        if let Some(pending) = pending.as_ref() {
            let original_seeds = if pending.enrollment_bootstrap_addresses.is_empty() {
                &pending.control_bootstrap_addresses
            } else {
                &pending.enrollment_bootstrap_addresses
            };
            let seeds_match = if original_seeds.is_empty() {
                config.control_bootstrap_addresses.contains(&pending.address)
            } else {
                original_seeds == &config.control_bootstrap_addresses
            };
            if (pending.invite_code == config.invite_code || pending.invite_code.is_empty())
                && seeds_match
                && pending.controller_signing_key.as_ref().is_none_or(|key| Some(key) == config.controller_signing_key.as_ref())
                && pending.controller_peer_id.as_ref().is_none_or(|peer| Some(peer) == config.controller_peer_id.as_ref())
                && pending.control_network_id == config.control_network_id
                && pending.control_private_network_key.as_ref().is_none_or(|key| Some(key) == config.control_private_network_key.as_ref())
            {
                let mut merged = pending.clone();
                merged.invite_code = config.invite_code;
                merged.controller_peer_id = config.controller_peer_id;
                merged.controller_signing_key = config.controller_signing_key;
                merged.control_private_network_key = config.control_private_network_key;
                if merged.control_bootstrap_addresses.is_empty() {
                    merged.control_bootstrap_addresses = config.control_bootstrap_addresses;
                }
                config = merged;
            } else {
                return DaemonResponse::Error(
                    "Pending registration differs; refusing to overwrite identity".into(),
                );
            }
        }

        self.finish_registration(config).await
    }

    // Caller holds control_sync across pending-state selection and commit.
    async fn finish_registration(&self, mut config: ServerConfig) -> DaemonResponse {

        if let Err(e) = config.ensure_wireguard_keypair() {
            return DaemonResponse::Error(format!("Failed to generate WireGuard keypair: {}", e));
        }
        if let Err(e) = config.ensure_control_keypair() {
            return DaemonResponse::Error(format!("Failed to generate control identity: {}", e));
        }
        if let Err(e) = config.ensure_control_encryption_key() {
            return DaemonResponse::Error(format!(
                "Failed to generate control encryption identity: {}",
                e
            ));
        }

        if config.enrollment_bootstrap_addresses.is_empty() {
            config.enrollment_bootstrap_addresses = config.control_bootstrap_addresses.clone();
        }
        let node_name = config
            .enrollment_node_name
            .get_or_insert_with(|| {
                // ponytail: old pending files lack the original name; preserve it from this upgrade onward.
                std::env::var("HOSTNAME").unwrap_or_else(|_| "cat4igp-client".to_string())
            })
            .clone();
        // Persist the stable enrollment identity before releasing the invite.
        if let Err(error) = config.save(&self.config.data_dir) {
            return DaemonResponse::Error(format!("Failed to save pending registration: {error}"));
        }
        *self.server_config.lock().await = Some(config.clone());
        let bootstrap_addresses = config.control_bootstrap_addresses.clone();
        let registration = match control::enroll(&mut config, &bootstrap_addresses, node_name).await
        {
            Ok(response) => response,
            Err(e) => {
                return DaemonResponse::Error(format!("Registration failed: {}", e));
            }
        };
        match registration {
            cat4igp_shared::control::ControlResponse::Enrolled(_) => {}
            cat4igp_shared::control::ControlResponse::Rejected(error) => {
                match persist_enrollment_rejection(&mut config, &self.config.data_dir, &error) {
                    Ok(true) => *self.server_config.lock().await = Some(config),
                    Ok(false) => {},
                    Err(save_error) => return DaemonResponse::Error(format!("Registration rejected: {error}; failed to save rejection: {save_error}")),
                }
                return DaemonResponse::Error(format!("Registration rejected by controller: {error}"));
            }
            _ => return DaemonResponse::Error("Unexpected enrollment response; pending registration retained".into()),
        }

        if let Err(error) = topology_cache::initialize_journal(&self.config.data_dir, &config) {
            return DaemonResponse::Error(format!("Failed to initialize revision journal: {error}"));
        }
        config.revision_journal = true;
        config.invite_code.clear();
        if let Err(e) = config.save(&self.config.data_dir) {
            return DaemonResponse::Error(format!("Failed to save server config: {}", e));
        }

        let mut server_config = self.server_config.lock().await;
        *server_config = Some(config);
        drop(server_config);
        self.control_wake.notify_one();

        DaemonResponse::Ok(Some("Registration successful".to_string()))
    }

    async fn handle_restart(&self) -> DaemonResponse {
        // In a real implementation, this would restart the daemon process
        DaemonResponse::Ok(Some("Restart signal sent".to_string()))
    }

    async fn handle_shutdown(&self) -> DaemonResponse {
        DaemonResponse::Ok(Some("Shutdown signal sent".to_string()))
    }

    async fn handle_get_config(&self) -> DaemonResponse {
        let hostnames = self.hostnames.lock().await;
        let mut config = (*self.config).clone();
        config.public_hostname_ipv4 = hostnames.0.clone();
        config.public_hostname_ipv6 = hostnames.1.clone();
        match serde_json::to_value(&config) {
            Ok(value) => DaemonResponse::Config(value),
            Err(e) => DaemonResponse::Error(format!("Failed to serialize config: {}", e)),
        }
    }

    async fn handle_modify_config(
        &self,
        public_hostname_ipv4: Option<String>,
        public_hostname_ipv6: Option<String>,
    ) -> DaemonResponse {
        if public_hostname_ipv4.is_none() && public_hostname_ipv6.is_none() {
            return DaemonResponse::Error("No configuration parameters provided".into());
        }
        for (hostname, ipv6) in [
            (&public_hostname_ipv4, false),
            (&public_hostname_ipv6, true),
        ] {
            if let Some(hostname) = hostname {
                if !valid_hostname(hostname, ipv6) {
                    return DaemonResponse::Error("Invalid public hostname".into());
                }
            }
        }
        let Some(path) = &self.config_path else {
            return DaemonResponse::Error("No configuration file available to update".into());
        };
        let mut hostnames = self.hostnames.lock().await;
        let result = (|| -> io::Result<()> {
            use std::io::Read;
            use std::io::Write;
            use std::os::fd::AsRawFd;
            use std::os::unix::fs::MetadataExt;
            use std::os::unix::fs::OpenOptionsExt;
            #[cfg(not(target_os = "linux"))]
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "safe configuration replacement is only supported on Linux",
            ));
            let mut original = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)?;
            let metadata = original.metadata()?;
            if !metadata.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "configuration path is not a regular file",
                ));
            }
            // ponytail: check other platforms' ACLs before enabling configuration replacement there.
            #[cfg(target_os = "linux")]
            {
                let count =
                    unsafe { libc::flistxattr(original.as_raw_fd(), std::ptr::null_mut(), 0) };
                if count > 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "configuration has ACLs or extended attributes; edit it manually",
                    ));
                }
                if count < 0 {
                    let error = io::Error::last_os_error();
                    if error.raw_os_error() != Some(libc::ENOTSUP) {
                        return Err(error);
                    }
                }
            }
            let mut content = String::new();
            original.read_to_string(&mut content)?;
            // Validate the complete file before changing any source spans.
            let disk_config: ClientConfig = toml::from_str(&content)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid client configuration; legacy control fields require manual migration"))?;
            if disk_config.public_hostname_ipv4 != hostnames.0
                || disk_config.public_hostname_ipv6 != hostnames.1
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "configuration hostnames changed on disk; restart the daemon",
                ));
            }
            #[derive(serde::Deserialize)]
            struct HostnameSpans {
                public_hostname_ipv4: Option<toml::Spanned<String>>,
                public_hostname_ipv6: Option<toml::Spanned<String>>,
            }
            let spans: HostnameSpans = toml::from_str(&content)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            let mut edits = Vec::new();
            let mut prefix = String::new();
            for (key, value, span) in [
                (
                    "public_hostname_ipv4",
                    &public_hostname_ipv4,
                    spans.public_hostname_ipv4,
                ),
                (
                    "public_hostname_ipv6",
                    &public_hostname_ipv6,
                    spans.public_hostname_ipv6,
                ),
            ] {
                if let Some(value) = value {
                    let encoded = toml::Value::String(value.clone()).to_string();
                    if let Some(span) = span {
                        edits.push((span.span(), encoded));
                    } else {
                        prefix.push_str(&format!("{key} = {encoded}\n"));
                    }
                }
            }
            edits.sort_by_key(|(span, _)| std::cmp::Reverse(span.start));
            for (span, value) in edits {
                content.replace_range(span, &value);
            }
            content.insert_str(0, &prefix);
            let parent = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let directory = std::fs::File::open(parent)?;
            let temporary = parent.join(format!(
                ".cat4igp-config-{:032x}.tmp",
                rand::random::<u128>()
            ));
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temporary)?;
            let written = (|| {
                if unsafe { libc::fchown(file.as_raw_fd(), metadata.uid(), metadata.gid()) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                file.set_permissions(metadata.permissions())?;
                file.write_all(content.as_bytes())?;
                file.sync_all()?;
                // ponytail: operator edits must not race replacement; add shared file locking if needed.
                std::fs::rename(&temporary, path)?;
                Ok(())
            })();
            if written.is_err() {
                let _ = std::fs::remove_file(&temporary);
            }
            written?;
            if let Some(value) = public_hostname_ipv4 {
                hostnames.0 = (!value.is_empty()).then_some(value);
            }
            if let Some(value) = public_hostname_ipv6 {
                hostnames.1 = (!value.is_empty()).then_some(value);
            }
            directory.sync_all().map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("update published but directory sync failed: {error}"),
                )
            })
        })();
        match result {
            Ok(()) => {
                self.control_wake.notify_one();
                DaemonResponse::Ok(Some("Configuration updated".into()))
            }
            Err(error) => DaemonResponse::Error(format!("Failed to update configuration: {error}")),
        }
    }

    /// Get the shared secret value
    pub fn get_secret(&self) -> &str {
        self.secret.value()
    }

    /// Get the daemon socket path
    pub fn get_socket_path(&self) -> &Path {
        &self.config.daemon_socket
    }

    /// Check if server is configured
    pub async fn is_server_configured(&self) -> bool {
        self.server_config.lock().await.is_some()
    }

    pub async fn run_until_shutdown(
        &self,
        shutdown: impl Future<Output = io::Result<()>>,
    ) -> io::Result<()> {
        let running = self.run();
        tokio::pin!(running);
        tokio::select! {
            result = &mut running => result,
            signal = shutdown => {
                // notify_one retains a permit if startup has not reached the accept loop.
                self.stopping.notify_one();
                running.await?;
                signal
            }
        }
    }

    #[cfg(test)]
    async fn assert_immediate_shutdown_drains_tasks(signal_error: bool) {
        let directory = tempfile::TempDir::new().unwrap();
        let config = ClientConfig {
            daemon_socket: directory.path().join("daemon.sock"),
            data_dir: directory.path().to_path_buf(),
            ..Default::default()
        };
        let daemon = Self::new(config).await.unwrap();
        let (dropped, drained) = tokio::sync::oneshot::channel();
        struct OnDrop(Option<tokio::sync::oneshot::Sender<()>>);
        impl Drop for OnDrop {
            fn drop(&mut self) { let _ = self.0.take().unwrap().send(()); }
        }
        let guard = OnDrop(Some(dropped));
        daemon.tasks.lock().unwrap().spawn(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        });
        let result = daemon.run_until_shutdown(async {
            if signal_error { Err(io::Error::other("signal failed")) } else { Ok(()) }
        }).await;
        assert_eq!(result.as_ref().err().map(ToString::to_string), signal_error.then(|| "signal failed".to_string()));
        drained.await.unwrap();
        assert!(daemon.tasks.lock().unwrap().is_empty());
        assert!(!daemon.get_socket_path().exists());
    }

    #[cfg(test)]
    async fn assert_shutdown_preserves_run_error() {
        let directory = tempfile::TempDir::new().unwrap();
        let socket = directory.path().join("daemon.sock");
        std::fs::write(&socket, b"unmanaged").unwrap();
        let daemon = Self::new(ClientConfig {
            daemon_socket: socket.clone(),
            data_dir: directory.path().to_path_buf(),
            ..Default::default()
        }).await.unwrap();
        let error = daemon.run_until_shutdown(async { Ok(()) }).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(socket).unwrap(), b"unmanaged");
    }

    /// Start the daemon's Unix socket server
    pub async fn run(&self) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
        // Create parent directory if it doesn't exist
        if let Some(parent) = self.config.daemon_socket.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(self.config.daemon_socket.with_extension("sock.lock"))?;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut guard = RunGuard {
            daemon: self,
            _lock: lock,
            socket: None,
        };
        match std::fs::symlink_metadata(&self.config.daemon_socket) {
            Ok(metadata) => {
                if !metadata.file_type().is_socket() {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "socket path is not a socket",
                    ));
                }
                match UnixStream::connect(&self.config.daemon_socket).await {
                    Ok(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::AddrInUse,
                            "daemon socket is active",
                        ));
                    }
                    Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                        std::fs::remove_file(&self.config.daemon_socket)?;
                    }
                    Err(error) => return Err(error),
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let listener = UnixListener::bind(&self.config.daemon_socket)?;
        let metadata = std::fs::symlink_metadata(&self.config.daemon_socket)?;
        guard.socket = Some((metadata.dev(), metadata.ino()));
        std::fs::set_permissions(&self.config.daemon_socket, std::fs::Permissions::from_mode(0o600))?;
        self.stopped
            .store(false, std::sync::atomic::Ordering::SeqCst);
        println!("✓ Listening on socket: {:?}", self.config.daemon_socket);

        if let Err(error) = self.restore_cached_topology().await {
            eprintln!("[daemon] cached topology restore failed: {error}");
            self.memory.set_last_poll_error(Some(error)).await;
        }

        if let Some(relay) = &self.config.control_relay {
            if relay.listen.port() == 0 || relay.target.port() == 0 || relay.target.ip().is_unspecified()
                || relay.target.ip().is_multicast() || relay.listen == relay.target
            {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid control relay listen or target address"));
            }
            let relay_listener = tokio::net::TcpListener::bind(relay.listen).await?;
            let target = relay.target;
            self.tasks.lock().unwrap().spawn(async move {
                if let Err(error) = control_relay::run(relay_listener, target).await {
                    eprintln!("[daemon] control relay stopped: {error}");
                }
            });
        }

        if let Err(error) = self.start_control_plane().await {
            eprintln!("[daemon] control plane start failed: {error}");
            self.memory.set_last_poll_error(Some(error)).await;
        }
        let daemon_for_control = self.clone_for_handler();
        self.tasks.lock().unwrap().spawn(async move {
            daemon_for_control.run_control_update_loop().await;
        });
        #[cfg(target_os = "linux")]
        {
            let daemon_for_network = self.clone_for_handler();
            self.tasks.lock().unwrap().spawn(async move {
                daemon_for_network.run_network_change_loop().await;
            });
        }

        loop {
            let accepted = tokio::select! {
                _ = self.stopping.notified() => break,
                accepted = listener.accept() => accepted,
            };
            match accepted {
                Ok((stream, _)) => {
                    let daemon = self.clone_for_handler();
                    let mut tasks = self.tasks.lock().unwrap();
                    while tasks.try_join_next().is_some() {}
                    tasks.spawn(async move {
                        if let Err(e) = handle_client(stream, daemon).await {
                            eprintln!("Error handling client: {}", e);
                        }
                    });
                }
                Err(e) => {
                    return Err(e);
                }
            }
        }
        let mut tasks = {
            let mut tasks = self.tasks.lock().unwrap();
            self.stopped
                .store(true, std::sync::atomic::Ordering::SeqCst);
            std::mem::take(&mut *tasks)
        };
        tasks.shutdown().await;
        #[cfg(target_os = "linux")]
        if let Err(error) = self.memory.cleanup_l2tp().await {
            eprintln!("[daemon] L2TP cleanup failed: {error}");
        }
        #[cfg(target_os = "linux")]
        if let Err(error) = self.memory.cleanup_openvpn_tunnels().await {
            eprintln!("[daemon] OpenVPN cleanup failed: {error}");
        }
        if let Some(plane) = self.control_plane.lock().unwrap().take() {
            plane.stop();
        }
        Ok(())
    }

    /// Clone the necessary state for a handler task
    fn clone_for_handler(&self) -> Arc<Self> {
        // We need to restructure to use Arc<Daemon> instead
        // For now, create a simplified approach
        Arc::new(Daemon {
            config: self.config.clone(),
            config_path: self.config_path.clone(),
            hostnames: Arc::clone(&self.hostnames),
            openvpn_stun: Arc::clone(&self.openvpn_stun),
            server_config: Arc::clone(&self.server_config),
            secret: SharedSecret {
                secret: self.secret.secret.clone(),
            },
            // do not clone memory! clone the Arc instead
            memory: Arc::clone(&self.memory),
            control_sync: Arc::clone(&self.control_sync),
            control_wake: Arc::clone(&self.control_wake),
            control_plane: Arc::clone(&self.control_plane),
            last_controller_snapshot: Arc::clone(&self.last_controller_snapshot),
            tunnel_progress: Arc::clone(&self.tunnel_progress),
            controller_version: Arc::clone(&self.controller_version),
            server_features: Arc::clone(&self.server_features),
            refresh_state: Arc::clone(&self.refresh_state),
            tasks: Arc::clone(&self.tasks),
            stopping: Arc::clone(&self.stopping),
            stopped: Arc::clone(&self.stopped),
        })
    }

    async fn start_control_plane(&self) -> Result<(), String> {
        if self.control_plane.lock().unwrap().is_some() {
            return Ok(());
        }
        let mut config = self
            .server_config
            .lock()
            .await
            .clone()
            .ok_or_else(|| "control plane is not enrolled".to_string())?;
        // Pending enrollment must not discover/save concurrently with RegisterBundle.
        if config.control_node_id.is_none() {
            return Err("control plane is not enrolled".to_string());
        }
        let (updates, mut received) = mpsc::channel(8);
        let mut tasks = self.tasks.lock().unwrap();
        if self.stopped.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("daemon stopped".into());
        }
        if self.control_plane.lock().unwrap().is_some() {
            return Ok(());
        }
        let plane = control::start(config.clone(), updates, Arc::clone(&self.server_config))?;
        *self.control_plane.lock().unwrap() = Some(plane);
        let daemon = self.clone_for_handler();
        tasks.spawn(async move {
            while let Some(snapshot) = received.recv().await {
                if let Err(error) = daemon.apply_pushed_snapshot(snapshot).await {
                    eprintln!("[daemon] pushed topology apply failed: {error}");
                    daemon.memory.set_last_poll_error(Some(error)).await;
                }
            }
        });
        Ok(())
    }

    async fn run_control_update_loop(self: Arc<Self>) {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        loop {
            tokio::select! {
                _ = interval.tick() => {},
                _ = self.control_wake.notified() => {},
            }
            if let Err(error) = self.sync_control_snapshot().await {
                self.handle_control_sync_failure(error).await;
            }
        }
    }

    async fn handle_control_sync_failure(&self, error: String) {
        if let Err(restore_error) = self.restore_cached_topology().await {
            eprintln!("[daemon] cached topology retry failed: {restore_error}");
        }
        if error != "control plane is not enrolled" {
            eprintln!("[daemon] control snapshot sync failed: {error}");
            self.memory.set_last_poll_error(Some(error)).await;
        }
    }

    #[cfg(target_os = "linux")]
    async fn run_network_change_loop(self: Arc<Self>) {
        let (connection, _, mut messages) = match rtnetlink::new_multicast_connection(&[
            rtnetlink::MulticastGroup::Link,
            rtnetlink::MulticastGroup::Ipv4Ifaddr,
            rtnetlink::MulticastGroup::Ipv6Ifaddr,
        ]) {
            Ok(connection) => connection,
            Err(error) => {
                eprintln!("[daemon] network change watcher unavailable: {error}");
                return;
            }
        };
        use rtnetlink::packet_core::NetlinkPayload;
        use rtnetlink::packet_route::{RouteNetlinkMessage, link::LinkAttribute};
        let mut cat_indexes = std::collections::HashSet::new();
        tokio::pin!(connection);
        loop {
            let Some((message, _)) = (tokio::select! {
                _ = &mut connection => None,
                message = messages.next() => message,
            }) else { break };
            let index = match message.payload {
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(link) | RouteNetlinkMessage::DelLink(link)) => {
                    let index = link.header.index;
                    if let Some(name) = link.attributes.iter().find_map(|a| match a { LinkAttribute::IfName(name) => Some(name), _ => None }) {
                        if name.starts_with("cat") { cat_indexes.insert(index); continue; }
                        cat_indexes.remove(&index);
                    }
                    index
                }
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewAddress(address) | RouteNetlinkMessage::DelAddress(address)) => address.header.index,
                _ => continue,
            };
            if cat_indexes.contains(&index) { continue; }
            let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
            if !unsafe { libc::if_indextoname(index, name.as_mut_ptr()) }.is_null() {
                let name = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }.to_string_lossy();
                if name.starts_with("cat") { cat_indexes.insert(index); continue; }
            }
            if let Err(error) = self.trigger_network_refresh().await { eprintln!("[daemon] refresh scheduling failed: {error}"); }
            tokio::time::sleep(Duration::from_secs(1)).await;
            if let Err(error) = self.sync_control_snapshot().await {
                if error != "control plane is not enrolled" {
                    eprintln!("[daemon] network-change endpoint refresh failed: {error}");
                }
            }
        }
    }
    async fn restore_cached_topology(&self) -> Result<(), String> {
        let mut topology_started = self.control_sync.lock().await;
        if *topology_started { return Ok(()); }
        let Some(mut config) = self.server_config.lock().await.clone() else { return Ok(()); };
        if config.control_node_id.is_none() { return Ok(()); }
        let (snapshot, mut ports) = match topology_cache::load(&self.config.data_dir, &config) {
            Ok(cache) => cache,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(format!("topology cache cannot be restored: {error}; preserve the cache and recover using a trusted revision high-water mark")),
        };
        if snapshot.revision > config.topology_revision {
            config.topology_revision = snapshot.revision;
            config.save(&self.config.data_dir).map_err(|e| e.to_string())?;
            *self.server_config.lock().await = Some(config.clone());
        }
        self.restore_refresh_active(&snapshot).await?;
        self.refresh_active_ports(&snapshot, &mut ports).await;
        self.memory.restore_ports(&ports).await?;
        let key = config.wg_private_key.as_deref().filter(|s| !s.is_empty())
            .ok_or("wireguard private key missing from server configuration")?;
        self.memory.apply_topology_snapshot(snapshot, key).await?;
        *topology_started = true;
        Ok(())
    }

    async fn cache_topology(&self, config: &mut ServerConfig, snapshot: &TopologySnapshot) -> Result<(), String> {
        let mut ports = self.memory.cached_ports().await;
        // Preserve durable reservations before restoration, but a completed refresh
        // may replace them once the previous cache is journal-verified.
        let (cached, committed) = match topology_cache::load(&self.config.data_dir, config) {
            Ok((_, ports)) => (ports, config.revision_journal),
            Err(_) => (topology_cache::load_reservations(&self.config.data_dir, config, snapshot)
                .map_err(|error| error.to_string())?, false),
        };
        for (id, port) in cached {
            if let Some(tunnel) = snapshot.tunnels.iter().find(|tunnel| tunnel.tunnel_id == id) {
                if let Some(&current) = ports.get(&id).filter(|current| **current != port) {
                    if !committed
                        || !self.persisted_refresh_port_matches(config, tunnel, current)?
                        || topology_cache::load_reservations(&self.config.data_dir, config, snapshot)
                            .map_err(|error| error.to_string())?.get(&id) != Some(&port)
                    {
                        return Err(format!("conflicting cached port for tunnel {id}"));
                    }
                }
                ports.entry(id).or_insert(port);
            }
        }
        self.memory.restore_ports(&ports).await?;
        ports.retain(|id, _| snapshot.tunnels.iter().any(|tunnel| tunnel.tunnel_id == *id));
        topology_cache::save(&self.config.data_dir, config, snapshot, &ports).map_err(|e| e.to_string())?;
        config.topology_revision = snapshot.revision;
        config.save(&self.config.data_dir).map_err(|e| e.to_string())?;
        *self.server_config.lock().await = Some(config.clone());
        Ok(())
    }


    async fn apply_pushed_snapshot(&self, snapshot: TopologySnapshot) -> Result<(), String> {
        let mut topology_started = self.control_sync.lock().await;
        let mut config = self
            .server_config
            .lock()
            .await
            .clone()
            .ok_or_else(|| "control plane is not enrolled".to_string())?;
        if snapshot.node_id != config.control_node_id.unwrap_or_default()
            || snapshot.revision < config.topology_revision
        {
            return Ok(());
        }
        let private_key = config
            .wg_private_key
            .as_deref()
            .filter(|key| !key.is_empty())
            .ok_or_else(|| "wireguard private key missing from server configuration".to_string())?
            .to_owned();
        self.cache_topology(&mut config, &snapshot).await?;
        *topology_started = true;
        self.restore_refresh_active(&snapshot).await?;
        self.observe_tunnel_snapshot(&snapshot);
        self.reconcile_live_topology(&mut config, &snapshot, &private_key, false).await?;
        self.reconcile_refresh(&mut config, &snapshot).await?;
        self.observe_handshakes(&self.memory.live_wireguard_stats().await);
        self.report_connectivity().await;
        self.cache_topology(&mut config, &snapshot).await?;
        if self.memory.disconnected_tunnel_ids().await.is_empty() {
            self.memory.set_last_poll_error(None).await;
        }
        Ok(())
    }

    async fn sync_control_snapshot(&self) -> Result<(), String> {
        self.start_control_plane().await?;
        let mut topology_started = self.control_sync.lock().await;
        let mut config = self
            .server_config
            .lock()
            .await
            .clone()
            .ok_or_else(|| "control plane is not enrolled".to_string())?;
        if config.controller_peer_id.is_none() || config.control_bootstrap_addresses.is_empty() {
            return Err("control plane is not enrolled".to_string());
        }


        let plane = self
            .control_plane
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| "control plane is not enrolled".to_string())?;
        let local_features = self.feature_support();
        #[cfg(target_os = "linux")]
        let (local_features, openvpn_listener_ports) = if local_features.openvpn.is_some() {
            let reachability = self.openvpn_reachability().await;
            let ports = self.openvpn_listener_report().await;
            (cat4igp_shared::control::FeatureSupport { openvpn_reachability: Some(reachability), ..local_features }, Some(ports))
        } else {
            (local_features, None)
        };
        #[cfg(not(target_os = "linux"))]
        let openvpn_listener_ports = None;
        let report = ClientReport {
            features: local_features,
            client_version: Some(env!("CARGO_PKG_VERSION").into()),
            openvpn_listener_ports,
        };
        let features = match plane.request(ControlRequest::Features(report)).await? {
            ControlResponse::Features(reply) => {
                *self.controller_version.lock().unwrap() = reply.controller_version().map(str::to_owned);
                reply.features
            },
            ControlResponse::Rejected(error) => return Err(error),
            _ => return Err("controller does not advertise feature support".into()),
        };
        *self.server_features.write().unwrap() = Some(features);
        let response = plane
            .request(cat4igp_shared::control::ControlRequest::Snapshot)
            .await?;
        config
            .save(&self.config.data_dir)
            .map_err(|error| error.to_string())?;
        *self.server_config.lock().await = Some(config.clone());

        match response {
            ControlResponse::SnapshotEnvelope(envelope) => {
                let signing_key = config
                    .controller_signing_key
                    .as_deref()
                    .ok_or_else(|| "controller signing key is not enrolled".to_string())?;
                let encryption_key = config
                    .control_encryption_private_key
                    .as_deref()
                    .ok_or_else(|| "control encryption identity is not enrolled".to_string())?;
                let node_id = config
                    .control_node_id
                    .ok_or_else(|| "control node id is not enrolled".to_string())?;
                let snapshot = cat4igp_shared::control::open_topology_snapshot(
                    signing_key,
                    encryption_key,
                    &config.control_network_id,
                    node_id,
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_err(|_| "system clock is before Unix epoch".to_string())?
                        .as_millis()
                        .try_into()
                        .map_err(|_| "system clock is out of range".to_string())?,
                    &envelope,
                )
                .map_err(str::to_string)?;
                if snapshot.revision < config.topology_revision {
                    return Err("controller returned a stale topology snapshot".to_string());
                }
                let private_key = config
                    .wg_private_key
                    .as_deref()
                    .filter(|key| !key.is_empty())
                    .ok_or_else(|| {
                        "wireguard private key missing from server configuration".to_string()
                    })?
                    .to_owned();
                self.cache_topology(&mut config, &snapshot).await?;
                *topology_started = true;
                self.restore_refresh_active(&snapshot).await?;
                self.observe_tunnel_snapshot(&snapshot);
                *self.last_controller_snapshot.lock().unwrap() = Some(std::time::Instant::now());
                self.reconcile_live_topology(&mut config, &snapshot, &private_key, true).await?;
                self.reconcile_refresh(&mut config, &snapshot).await?;
                self.report_connectivity().await;
                if features.wireguard_stats {
                    let stats = self.memory.live_wireguard_stats().await;
                    self.observe_handshakes(&stats);
                    for batch in stats.chunks(cat4igp_shared::control::WIREGUARD_STATS_BATCH) {
                        if !matches!(plane.request(ControlRequest::WireguardStats(batch.to_vec())).await, Ok(ControlResponse::Accepted)) {
                            break;
                        }
                    }
                }
                self.cache_topology(&mut config, &snapshot).await?;
                if self.memory.disconnected_tunnel_ids().await.is_empty() {
                    self.memory.set_last_poll_error(None).await;
                }
                Ok(())
            }
            ControlResponse::Rejected(error) => Err(error),
            _ => Err("unexpected control response".to_string()),
        }
    }

    async fn reconcile_live_topology(&self, config: &mut ServerConfig, snapshot: &TopologySnapshot,
        private_key: &str, retry_existing: bool,
    ) -> Result<(), String> {
        let (errors, blocked) = self.memory.remove_stale_topology(snapshot).await;
        if let Err(error) = self.answer_pending_tunnels(config, snapshot, retry_existing, &blocked).await {
            eprintln!("[daemon] topology answer failed: {error}");
        }
        self.cache_topology(config, snapshot).await?;
        let (result, listener_released) = self.memory.apply_cleaned_topology(snapshot, private_key, errors, blocked).await;
        if listener_released { self.control_wake.notify_one(); }
        result
    }

    async fn answer_pending_tunnels(
        &self,
        config: &mut ServerConfig,
        snapshot: &TopologySnapshot,
        retry_existing: bool,
        blocked: &std::collections::HashSet<i32>,
    ) -> Result<(), String> {
        use WireguardAnswered::*;
        let local_features = self.feature_support();
        let server_features = *self.server_features.read().unwrap();
        let (ipv4, ipv6) = self.hostnames.lock().await.clone();
        let configured = [ipv4, ipv6];
        let resolved = [tokio::sync::OnceCell::new(), tokio::sync::OnceCell::new()];
        let detectors = [tokio::sync::OnceCell::new(), tokio::sync::OnceCell::new()];
        let eligible = |t: &cat4igp_shared::control::WireguardTunnelInfo| {
            !blocked.contains(&t.tunnel_id) && should_answer_wireguard(t, retry_existing)
        };
        if !snapshot.tunnels.iter().any(eligible) { return Ok(()); }
        let node_id = config.control_node_id.ok_or("control node id is not enrolled")?;
        let signing_key = config.ensure_control_keypair().map_err(|error| error.to_string())?;
        let controller_key = config.controller_encryption_key.as_deref().ok_or("controller encryption key is not enrolled")?;
        let plane = self.control_plane.lock().unwrap().clone().ok_or("control plane is not enrolled")?;
        let mut remaining = snapshot.tunnels.iter();
        let mut prepared = futures_util::stream::FuturesUnordered::new();
        loop {
            while prepared.len() < 8 {
                let Some(tunnel) = remaining.next() else { break; };
                if !eligible(tunnel) { continue; }
                let required = cat4igp_shared::control::FeatureSupport { wireguard: true, fec: tunnel.fec, faketcp: tunnel.faketcp, refresh_proxy: tunnel.refresh_mode == cat4igp_shared::control::RefreshMode::Proxy, refresh_dual_link: tunnel.refresh_mode == cat4igp_shared::control::RefreshMode::DualLink, ..Default::default() };
                if !local_features.supports(required) || !server_features.is_some_and(|features| features.supports(required)) {
                    self.observe_tunnel_answer(tunnel.tunnel_id, ProgressReason::UnsupportedFeatures);
                    continue;
                }
                let family = usize::from(tunnel.endpoint_ipv6);
                let endpoint = self.prepare_wireguard_endpoint(tunnel, configured[family].as_deref(), &resolved[family], &detectors[family]);
                prepared.push(async move { (tunnel, endpoint.await) });
            }
            let Some((tunnel, endpoint)) = prepared.next().await else { break; };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| "system clock is before Unix epoch".to_string())?
                .as_millis()
                .try_into()
                .map_err(|_| "system clock is out of range".to_string())?;
            let (endpoint, decline_type) = {
                match endpoint {
                    Ok(endpoint) => {
                        let advertised = self.memory.advertised_endpoint(tunnel.tunnel_id).await;
                        if tunnel.local_answered == Answered && tunnel.preferred_port == endpoint.port()
                            && advertised.as_deref().and_then(|old| old.parse().ok()) == Some(endpoint) {
                            continue;
                        }
                        (Some(endpoint.to_string()), None)
                    }
                    Err(error) => {
                        self.observe_tunnel_answer(tunnel.tunnel_id, if matches!(error, EndpointError::Port(_)) {
                            ProgressReason::RejectedPortExhausted
                        } else { ProgressReason::EndpointUnavailable });
                        eprintln!(
                            "[daemon] tunnel {} cannot advertise endpoint: {error}",
                            tunnel.tunnel_id
                        );
                        if self.memory.wireguard_is_active(tunnel.tunnel_id).await {
                            // Retain the existing answer and port even if the snapshot says unanswered.
                            continue;
                        }
                        if !matches!(tunnel.local_answered, Answered) {
                            self.memory.release_tunnel_port(tunnel.tunnel_id).await;
                        }
                        let decline = error.decline(server_features.is_some_and(|features| features.wireguard_extended_answers));
                        if tunnel.local_answered == decline || tunnel.local_answered == Answered { continue; }
                        (None, Some(decline.into()))
                    }
                }
            };
            let answer = TunnelAnswer {
                tunnel_id: tunnel.tunnel_id,
                endpoint,
                decline_type,
                refresh: None,
            };
            // Keep submissions serialized so one client does not flood the controller queue.
            let response = plane
                .request(ControlRequest::TunnelAnswerEnvelope(
                    cat4igp_shared::control::seal_tunnel_answer(
                        &signing_key,
                        controller_key,
                        MessageMeta {
                            message_id: format!("{:032x}", rand08::random::<u128>()),
                            network_id: config.control_network_id.clone(),
                            recipient_node_id: node_id,
                            issued_at_ms: now,
                            expires_at_ms: now + 60_000,
                            topology_revision: config.topology_revision,
                        },
                        &answer,
                    )
                    .map_err(str::to_string)?,
                ))
                .await.map_err(|error| {
                    self.observe_tunnel_answer(tunnel.tunnel_id, ProgressReason::AnswerUnconfirmed);
                    error
                })?;
            match response {
                ControlResponse::Accepted => {
                    if let Some(endpoint) = answer.endpoint {
                        self.observe_tunnel_answer(tunnel.tunnel_id, ProgressReason::AnswerAccepted);
                        self.memory
                            .remember_endpoint(tunnel.tunnel_id, endpoint)
                            .await;
                    }
                }
                ControlResponse::Rejected(error) => {
                    self.observe_tunnel_answer(tunnel.tunnel_id, ProgressReason::AnswerRejected);
                    eprintln!("[daemon] tunnel {} answer rejected: {error}", tunnel.tunnel_id);
                    continue;
                }
                _ => {
                    self.observe_tunnel_answer(tunnel.tunnel_id, ProgressReason::AnswerUnconfirmed);
                    return Err(format!(
                        "unexpected answer response for tunnel {}",
                        tunnel.tunnel_id
                    ));
                }
            }
        }
        Ok(())
    }

    async fn report_connectivity(&self) {
        let disconnected = self.memory.disconnected_tunnel_ids().await;
        if disconnected.is_empty() {
            return;
        }
        self.memory
            .set_last_poll_error(Some(format!(
                "direct UDP handshake pending for tunnels: {}",
                disconnected
                    .into_iter()
                    .map(|id| id.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )))
            .await;
    }

    async fn public_hostname(&self, ipv6: bool) -> Option<String> {
        let hostnames = self.hostnames.lock().await;
        if ipv6 { &hostnames.1 } else { &hostnames.0 }.clone()
    }

    #[cfg(test)]
    async fn local_endpoint(&self, tunnel: &cat4igp_shared::control::WireguardTunnelInfo) -> Result<SocketAddr, String> {
        self.prepare_wireguard_endpoint(tunnel, self.public_hostname(tunnel.endpoint_ipv6).await.as_deref(),
            &tokio::sync::OnceCell::new(), &tokio::sync::OnceCell::new()).await.map_err(|error| error.to_string())
    }

    async fn prepare_wireguard_endpoint(
        &self,
        tunnel: &cat4igp_shared::control::WireguardTunnelInfo,
        hostname: Option<&str>,
        resolved: &tokio::sync::OnceCell<Result<std::net::IpAddr, String>>,
        detector: &tokio::sync::OnceCell<Result<crate::network::PublicIpDetector, String>>,
    ) -> Result<SocketAddr, EndpointError> {
        check_ip_socket(tunnel.endpoint_ipv6)?;
        if let Some(hostname) = hostname {
            let ip = resolved.get_or_init(|| async {
                openvpn_reachability::resolve_configured(hostname, 1, tunnel.endpoint_ipv6).await.map(|address| address.ip())
            }).await.as_ref().copied().map_err(Clone::clone)?;
            let port = self.memory.reserve_tunnel_port(tunnel.tunnel_id).await.map_err(EndpointError::Port)?;
            return Ok(SocketAddr::new(ip, port));
        }
        if tunnel.faketcp {
            return Err("FakeTCP requires a configured public hostname and TCP port forwarding; UDP STUN cannot discover its endpoint".into());
        }
        let active = self.memory.wireguard_is_active(tunnel.tunnel_id).await;
        if active && !tunnel.fec && tunnel.refresh_mode != cat4igp_shared::control::RefreshMode::Proxy {
            return Err("cannot refresh an active kernel WireGuard mapping: its UDP socket is inaccessible; retain the existing endpoint or configure a public hostname and port forwarding".into());
        }
        let detector = detector.get_or_init(|| async {
            let mut detector = crate::network::PublicIpDetector::new();
            tokio::time::timeout(Duration::from_secs(15), detector.init_mapping(tunnel.endpoint_ipv6)).await
                .map_err(|_| "STUN server discovery timed out".to_string())??;
            Ok(detector)
        }).await.as_ref().map_err(Clone::clone)?;
        if active {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
            let mut last_error = "no STUN server available for the requested address family".to_string();
            for server in detector.mapping_servers(tunnel.endpoint_ipv6) {
                match tokio::time::timeout_at(deadline, self.memory.wireguard_mapped_addr(tunnel.tunnel_id, server, detector.mapping_timeout())).await {
                    Ok(Ok(mapped)) => return Ok(mapped),
                    Ok(Err(error)) => last_error = error,
                    Err(_) => { last_error = "STUN refresh timed out".into(); break; }
                }
            }
            return Err(format!("active FEC mapping refresh failed: {last_error}").into());
        }
        let port = self.memory.reserve_tunnel_port(tunnel.tunnel_id).await.map_err(EndpointError::Port)?;
        tokio::time::timeout(
            std::time::Duration::from_secs(15),
            self.memory.inactive_wireguard_mapped_addr(tunnel.tunnel_id, detector, port, tunnel.endpoint_ipv6),
        ).await.map_err(|_| "STUN mapping discovery timed out".to_string())?.map_err(Into::into)
    }
}

#[derive(Debug)]
enum EndpointError { Port(io::Error), NoIpStack(io::Error), Discovery(String) }

impl From<String> for EndpointError {
    fn from(error: String) -> Self { Self::Discovery(error) }
}

impl From<&str> for EndpointError {
    fn from(error: &str) -> Self { Self::Discovery(error.into()) }
}

impl std::fmt::Display for EndpointError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Port(error) | Self::NoIpStack(error) => error.fmt(f),
            Self::Discovery(error) => f.write_str(error),
        }
    }
}

impl EndpointError {
    fn decline(&self, port_decline: bool) -> WireguardAnswered {
        match self {
            Self::Port(_) if port_decline => WireguardAnswered::RejectedPortExhausted,
            Self::NoIpStack(_) => WireguardAnswered::RejectedNoIpStack,
            _ => WireguardAnswered::RejectedGeneric,
        }
    }
}

fn check_ip_socket(ipv6: bool) -> Result<(), EndpointError> {
    let address = if ipv6 { SocketAddr::from(([0u16; 8], 0)) } else { SocketAddr::from(([0u8; 4], 0)) };
    std::net::UdpSocket::bind(address).map(drop).map_err(|error| {
        if matches!(error.raw_os_error(), Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT | libc::EADDRNOTAVAIL)) {
            EndpointError::NoIpStack(error)
        } else { EndpointError::Discovery(error.to_string()) }
    })
}

fn should_answer_wireguard(tunnel: &cat4igp_shared::control::WireguardTunnelInfo, retry_existing: bool) -> bool {
    use WireguardAnswered::*;
    tunnel.refresh.pending.is_none() && match tunnel.local_answered {
        Unanswered => true,
        RejectedPortExhausted => true,
        RejectedGeneric | RejectedNoIpStack | RejectedFakeTCPNotSupported => retry_existing,
        Answered => retry_existing && tunnel.refresh_mode != cat4igp_shared::control::RefreshMode::DualLink,
        Unknown | UnknownCode(_) => false,
    }
}

fn valid_hostname(value: &str, ipv6: bool) -> bool {
    if value.is_empty() {
        return true;
    }
    if let Ok(address) = value.parse::<std::net::IpAddr>() {
        return address.is_ipv6() == ipv6 && !address.is_unspecified() && !address.is_multicast();
    }
    let name = value.strip_suffix('.').unwrap_or(value);
    name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// Handle a client connection
async fn handle_client(mut stream: UnixStream, daemon: Arc<Daemon>) -> io::Result<()> {
    // Read the request
    let mut len_bytes = [0u8; 4];
    stream.read_exact(&mut len_bytes).await?;
    let len = u32::from_be_bytes(len_bytes) as usize;

    if len > 1024 * 1024 {
        // Max 1MB message
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Message too large",
        ));
    }

    let mut buffer = vec![0u8; len];
    stream.read_exact(&mut buffer).await?;

    let message: IpcMessage = serde_json::from_slice(&buffer)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("Invalid JSON: {}", e)))?;

    // Stop only after replying, and only for an authenticated Shutdown.
    let shutdown =
        matches!(message.request, DaemonRequest::Shutdown) && daemon.secret.verify(&message.secret);
    // Handle the request
    let response = daemon
        .handle_request(message.request, &message.secret)
        .await;

    // Send the response
    let response_bytes = serde_json::to_vec(&response).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Failed to serialize response: {}", e),
        )
    })?;

    let response_len = (response_bytes.len() as u32).to_be_bytes();
    let sent = async {
        stream.write_all(&response_len).await?;
        stream.write_all(&response_bytes).await?;
        stream.flush().await
    }
    .await;
    if shutdown {
        daemon.stopping.notify_one();
    }
    sent
}

#[cfg(test)]
#[path = "daemon_test.rs"]
mod tests;

#[cfg(test)]
#[tokio::test]
async fn signal_shutdown_waits_for_cleanup_and_preserves_errors() {
    Daemon::assert_immediate_shutdown_drains_tasks(false).await;
    Daemon::assert_immediate_shutdown_drains_tasks(true).await;
    Daemon::assert_shutdown_preserves_run_error().await;
}
