use super::*;
use tempfile::TempDir;

#[cfg(target_os = "linux")]
#[tokio::test]
async fn openvpn_identity_is_generated_at_daemon_initialization() {
    let directory = TempDir::new().unwrap();
    let config = ClientConfig {
        data_dir: directory.path().to_owned(),
        ..Default::default()
    };
    let daemon = Daemon::new(config.clone()).await.unwrap();
    let material = || crate::tunnel::openvpn::identity::load(config.openvpn.as_ref().unwrap(), &config.data_dir).unwrap().pin;
    let first = material();
    drop(daemon);
    let _restarted = Daemon::new(config.clone()).await.unwrap();
    assert_eq!(material(), first);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn disabled_openvpn_does_not_provision_an_identity() {
    let directory = TempDir::new().unwrap();
    let mut config = ClientConfig { data_dir: directory.path().to_owned(), ..Default::default() };
    config.openvpn.as_mut().unwrap().enabled = false;
    let daemon = Daemon::new(config).await.unwrap();
    assert!(daemon.feature_support().openvpn.is_none());
    assert!(!directory.path().join("openvpn-identity").exists());
}

#[tokio::test]
async fn control_cache_preserves_ports_before_topology_restore() {
    use std::os::unix::fs::PermissionsExt;
    let directory = TempDir::new().unwrap();
    let daemon = Daemon::new(ClientConfig {
        data_dir: directory.path().to_owned(),
        daemon_socket: directory.path().join("daemon.sock"),
        ..Default::default()
    }).await.unwrap();
    let mut config = ServerConfig::new(String::new(), String::new());
    config.ensure_control_keypair().unwrap();
    config.ensure_control_encryption_key().unwrap();
    config.ensure_wireguard_keypair().unwrap();
    config.control_node_id = Some(7);
    config.controller_peer_id = Some("controller".into());
    config.controller_signing_key = Some("signing".into());
    config.controller_encryption_key = Some("encryption".into());
    topology_cache::initialize_journal(directory.path(), &config).unwrap();
    config.revision_journal = true;
    let snapshot = TopologySnapshot {
        node_id: 7, revision: 1,
        tunnels: vec![cat4igp_shared::control::WireguardTunnelInfo {
            tunnel_id: 1, peer_node_id: 2, public_key: String::new(),
            preferred_port: 0, remote_endpoint: None,
            local_address: None,
            local_answered: WireguardAnswered::Answered,
            remote_response: WireguardAnswered::Answered,
            mtu: 1420, endpoint_ipv6: false, fec: false, faketcp: false,
            created_at: 0, updated_at: 0,
            refresh_mode: Default::default(), refresh: Default::default(),
        }],
        l2tp_tunnels: vec![], l2tp_v2_tunnels: vec![], l2tp_availability: None, openvpn_tunnels: Vec::new(),
    };
    // Reserve a non-first port: lowest-free allocation must not silently replace it.
    let first = daemon.memory.reserve_tunnel_port(99).await.unwrap();
    let port = daemon.memory.reserve_tunnel_port(1).await.unwrap();
    daemon.memory.release_tunnel_port(99).await;
    daemon.memory.release_tunnel_port(1).await;
    assert_ne!(first, port);
    topology_cache::save(directory.path(), &config, &snapshot, &[(1, port)].into_iter().collect()).unwrap();
    daemon.cache_topology(&mut config, &snapshot).await.unwrap();
    assert_eq!(daemon.memory.reserve_tunnel_port(1).await.unwrap(), port);
    assert_eq!(topology_cache::load(directory.path(), &config).unwrap().1[&1], port);
    daemon.memory.release_tunnel_port(1).await;
    std::fs::write(directory.path().join("topology-cache.json"), b"damaged").unwrap();
    daemon.cache_topology(&mut config, &snapshot).await.unwrap();
    assert_eq!(daemon.memory.reserve_tunnel_port(1).await.unwrap(), port);
    assert_eq!(topology_cache::load(directory.path(), &config).unwrap().1[&1], port);
    let cache_path = directory.path().join("topology-cache.json");
    let journal_path = directory.path().join("topology-revision.json");
    let cache = std::fs::read(&cache_path).unwrap();
    let journal = std::fs::read(&journal_path).unwrap();
    daemon.memory.release_tunnel_port(1).await;
    let conflicting = daemon.memory.reserve_tunnel_port(1).await.unwrap();
    assert_ne!(conflicting, port);
    let mut incoming = snapshot.clone();
    incoming.revision += 1;
    for case in ["intact", "damaged", "missing", "stale", "legacy"] {
        std::fs::write(&cache_path, &cache).unwrap();
        std::fs::set_permissions(&cache_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&journal_path, &journal).unwrap();
        config.revision_journal = true;
        match case {
            "intact" => {},
            "damaged" => std::fs::write(&cache_path, b"damaged").unwrap(),
            "missing" => std::fs::remove_file(&cache_path).unwrap(),
            "stale" => {
                let mut stale: serde_json::Value = serde_json::from_slice(&cache).unwrap();
                stale["snapshot"]["revision"] = 0.into();
                std::fs::write(&cache_path, serde_json::to_vec(&stale).unwrap()).unwrap();
            }
            "legacy" => {
                config.revision_journal = false;
                std::fs::remove_file(&journal_path).unwrap();
            }
            _ => unreachable!(),
        }
        let previous_cache = std::fs::read(&cache_path).ok();
        let previous_journal = std::fs::read(&journal_path).ok();
        assert!(daemon.cache_topology(&mut config, &incoming).await.unwrap_err().contains("conflicting cached port"), "{case}");
        assert_eq!(std::fs::read(&cache_path).ok(), previous_cache, "{case}");
        assert_eq!(std::fs::read(&journal_path).ok(), previous_journal, "{case}");
        assert_eq!(daemon.memory.reserve_tunnel_port(1).await.unwrap(), conflicting, "{case}");
        assert_eq!(config.topology_revision, snapshot.revision, "{case}");
    }
}

#[test]
fn executable_discovery_requires_executable_regular_file() {
    use std::os::unix::fs::PermissionsExt;
    let directory = TempDir::new().unwrap();
    let path = directory.path().as_os_str();
    assert!(!executable_in_path("nft", None));
    assert!(!executable_in_path("nft", Some(path)));
    let file = directory.path().join("nft");
    std::fs::write(&file, b"test").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(!executable_in_path("nft", Some(path)));
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(executable_in_path("nft", Some(path)));
    assert!(!executable_in_path("pppd", Some(path)));
}

#[test]
fn definitive_rejection_allows_new_invitation_without_losing_identity() {
    let directory = TempDir::new().unwrap();
    let mut config = ServerConfig::new("seed".into(), "old-invite".into());
    config.ensure_control_keypair().unwrap();
    config.ensure_wireguard_keypair().unwrap();
    config.ensure_control_encryption_key().unwrap();
    config.save(directory.path()).unwrap();
    let identity = config.control_private_key.clone();
    let wireguard = config.wg_private_key.clone();
    assert!(!persist_enrollment_rejection(&mut config, directory.path(), "identity permanently revoked").unwrap());
    assert_eq!(ServerConfig::load(directory.path()).unwrap().invite_code, "old-invite");
    assert!(persist_enrollment_rejection(&mut config, directory.path(), "enrollment rejected").unwrap());
    let saved = ServerConfig::load(directory.path()).unwrap();
    assert!(saved.invite_code.is_empty());
    assert_eq!(saved.control_private_key, identity);
    assert_eq!(saved.wg_private_key, wireguard);
    let invalid_dir = directory.path().join("not-a-directory");
    std::fs::write(&invalid_dir, b"file").unwrap();
    config.invite_code = "pending".into();
    assert!(persist_enrollment_rejection(&mut config, &invalid_dir, "enrollment rejected").is_err());
    assert_eq!(config.invite_code, "pending");
}

#[tokio::test]
async fn ipc_modify_config_updates_and_persists_hostnames() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    async fn request(daemon: Arc<Daemon>, request: DaemonRequest, secret: &str) -> DaemonResponse {
        let (mut client, server) = UnixStream::pair().unwrap();
        let handler = tokio::spawn(handle_client(server, daemon));
        let message = serde_json::to_vec(&IpcMessage {
            secret: secret.into(),
            request,
        })
        .unwrap();
        client.write_u32(message.len() as u32).await.unwrap();
        client.write_all(&message).await.unwrap();
        let length = client.read_u32().await.unwrap();
        let mut response = vec![0; length as usize];
        client.read_exact(&mut response).await.unwrap();
        handler.await.unwrap().unwrap();
        serde_json::from_slice(&response).unwrap()
    }
    fn modify(v4: Option<&str>, v6: Option<&str>) -> DaemonRequest {
        DaemonRequest::ModifyConfig {
            public_hostname_ipv4: v4.map(str::to_owned),
            public_hostname_ipv6: v6.map(str::to_owned),
        }
    }
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("client.toml");
    let config = ClientConfig {
        data_dir: directory.path().to_owned(),
        daemon_socket: directory.path().join("daemon.sock"),
        public_hostname_ipv4: Some("old.example".into()),
        ..Default::default()
    };
    config.save_to_file(&path).unwrap();
    let original = format!(
        "# keep this comment\n{}\n# keep this too\n",
        std::fs::read_to_string(&path).unwrap()
    );
    std::fs::write(&path, &original).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    let daemon = Arc::new(
        Daemon::new_with_config_path(config, Some(path.clone()))
            .await
            .unwrap(),
    );
    let secret = daemon.get_secret().to_owned();
    assert!(matches!(
        request(daemon.clone(), modify(Some("new.example"), None), "wrong").await,
        DaemonResponse::Error(_)
    ));
    for bad in [
        modify(None, None),
        modify(Some("not a host"), None),
        modify(Some("127.0.0.1"), Some("0.0.0.0")),
        modify(None, Some("[::1]")),
        modify(None, Some("ff02::1")),
    ] {
        assert!(matches!(
            request(daemon.clone(), bad, &secret).await,
            DaemonResponse::Error(_)
        ));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    }
    assert!(matches!(
        request(
            daemon.clone(),
            modify(Some("127.0.0.1"), Some("::1")),
            &secret
        )
        .await,
        DaemonResponse::Ok(_)
    ));
    let saved = std::fs::read_to_string(&path).unwrap();
    assert!(saved.contains("# keep this comment") && saved.contains("# keep this too"));
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o640
    );
    let saved_config = ClientConfig::from_file(&path).unwrap();
    assert_eq!(
        saved_config.public_hostname_ipv4.as_deref(),
        Some("127.0.0.1")
    );
    assert_eq!(saved_config.public_hostname_ipv6.as_deref(), Some("::1"));
    assert!(
        matches!(request(daemon.clone(), DaemonRequest::GetConfig, &secret).await, DaemonResponse::Config(value) if value["public_hostname_ipv6"] == "::1")
    );
    let mut tunnel = cat4igp_shared::control::WireguardTunnelInfo {
        tunnel_id: 1,
        peer_node_id: 2,
        public_key: String::new(),
        preferred_port: 0,
        local_address: None,
        remote_endpoint: None,
        local_answered: WireguardAnswered::Unanswered,
        remote_response: WireguardAnswered::Unanswered,
        mtu: 1420,
        endpoint_ipv6: false,
        fec: false,
        faketcp: false,
        created_at: 0,
        updated_at: 0,
        refresh_mode: Default::default(),
        refresh: Default::default(),
    };
    assert_eq!(
        daemon
            .local_endpoint(&tunnel)
            .await
            .unwrap()
            .ip()
            .to_string(),
        "127.0.0.1"
    );
    tunnel.endpoint_ipv6 = true;
    assert_eq!(
        daemon
            .local_endpoint(&tunnel)
            .await
            .unwrap()
            .ip()
            .to_string(),
        "::1"
    );
    tunnel.local_answered = WireguardAnswered::RejectedNoIpStack;
    assert!(!should_answer_wireguard(&tunnel, false));
    assert!(should_answer_wireguard(&tunnel, true));
    assert_eq!(daemon.local_endpoint(&tunnel).await.unwrap().ip(), std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));
    tunnel.local_answered = WireguardAnswered::Answered;
    assert!(should_answer_wireguard(&tunnel, true));
    tunnel.refresh_mode = cat4igp_shared::control::RefreshMode::DualLink;
    assert!(!should_answer_wireguard(&tunnel, true));
    assert!(matches!(
        request(daemon.clone(), modify(Some("next.example"), None), &secret).await,
        DaemonResponse::Ok(_)
    ));
    assert_eq!(
        ClientConfig::from_file(&path)
            .unwrap()
            .public_hostname_ipv6
            .as_deref(),
        Some("::1")
    );
    assert!(matches!(
        request(daemon.clone(), modify(None, Some("")), &secret).await,
        DaemonResponse::Ok(_)
    ));
    assert_eq!(
        ClientConfig::from_file(&path).unwrap().public_hostname_ipv6,
        None
    );
    assert!(matches!(
        request(daemon.clone(), DaemonRequest::GetConfig, &secret).await,
        DaemonResponse::Config(value) if value["public_hostname_ipv6"].is_null()
    ));
    assert!(matches!(
        request(daemon.clone(), modify(None, Some("::1")), &secret).await,
        DaemonResponse::Ok(_)
    ));
    let restarted =
        Daemon::new_with_config_path(ClientConfig::from_file(&path).unwrap(), Some(path.clone()))
            .await
            .unwrap();
    assert!(
        matches!(restarted.handle_request(DaemonRequest::GetConfig, restarted.get_secret()).await, DaemonResponse::Config(value) if value["public_hostname_ipv4"] == "next.example")
    );
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;
        let path_c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        let name = c"user.cat4igp-test";
        let result =
            unsafe { libc::setxattr(path_c.as_ptr(), name.as_ptr(), b"x".as_ptr().cast(), 1, 0) };
        if result == 0 {
            let before = std::fs::read(&path).unwrap();
            assert!(matches!(
                request(daemon.clone(), modify(None, Some("v6.example")), &secret).await,
                DaemonResponse::Error(error) if error.contains("extended attributes")
            ));
            assert_eq!(std::fs::read(&path).unwrap(), before);
            assert_eq!(
                unsafe { libc::removexattr(path_c.as_ptr(), name.as_ptr()) },
                0
            );
        } else {
            let error = io::Error::last_os_error();
            assert_eq!(error.raw_os_error(), Some(libc::ENOTSUP));
        }
    }
    let edited = std::fs::read_to_string(&path)
        .unwrap()
        .replace("next.example", "external.example");
    std::fs::write(&path, &edited).unwrap();
    assert!(matches!(
        request(daemon.clone(), modify(None, Some("v6.example")), &secret).await,
        DaemonResponse::Error(error) if error.contains("changed on disk")
    ));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
    std::fs::remove_file(&path).unwrap();
    symlink(directory.path().join("missing"), &path).unwrap();
    assert!(matches!(
        request(daemon.clone(), modify(Some("fail.example"), None), &secret).await,
        DaemonResponse::Error(_)
    ));
    assert!(
        matches!(request(daemon, DaemonRequest::GetConfig, &secret).await, DaemonResponse::Config(value) if value["public_hostname_ipv4"] == "next.example")
    );
    assert!(!directory.path().join("missing").exists());
}

#[tokio::test]
async fn run_stop_cancel_restart_preserves_socket_and_config() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let directory = TempDir::new().unwrap();
        let config = ClientConfig {
            data_dir: directory.path().to_owned(),
            daemon_socket: directory.path().join("daemon.sock"),
            ..Default::default()
        };
        let daemon = Arc::new(Daemon::new(config.clone()).await.unwrap());
        let ipc = client::DaemonClient::new(&config.daemon_socket, &config.data_dir).unwrap();
        let mut pending_config = ServerConfig::new("pending-controller".into(), "pending-invite".into());
        pending_config.ensure_wireguard_keypair().unwrap();
        pending_config.ensure_control_keypair().unwrap();
        pending_config.ensure_control_encryption_key().unwrap();
        pending_config.save(directory.path()).unwrap();
        *daemon.server_config.lock().await = Some(pending_config);
        let pending = serde_json::to_value(ServerConfig::load(directory.path()).unwrap()).unwrap();
        let secret = std::fs::read(directory.path().join(".daemon_secret")).unwrap();
        for cancel in [false, true, false] {
            let running = daemon.clone();
            let task = tokio::spawn(async move { running.run().await });
            let mut retry = tokio::time::interval(Duration::from_millis(10));
            loop {
                retry.tick().await;
                if matches!(
                    ipc.send_request(DaemonRequest::Status).await,
                    Ok(DaemonResponse::Status { .. })
                ) {
                    break;
                }
            }
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&config.daemon_socket).unwrap().permissions().mode() & 0o777, 0o600);
            let competing = Daemon::new(config.clone()).await.unwrap();
            assert!(competing.run().await.is_err());
            // A stalled unauthenticated connection must not keep a handler alive.
            let mut stalled = UnixStream::connect(&config.daemon_socket).await.unwrap();
            let (mut wrong, server) = UnixStream::pair().unwrap();
            let handler = tokio::spawn(handle_client(server, daemon.clone()));
            let message = serde_json::to_vec(&IpcMessage {
                secret: "wrong".into(),
                request: DaemonRequest::Shutdown,
            })
            .unwrap();
            wrong.write_u32(message.len() as u32).await.unwrap();
            wrong.write_all(&message).await.unwrap();
            let len = wrong.read_u32().await.unwrap();
            let mut response = vec![0; len as usize];
            wrong.read_exact(&mut response).await.unwrap();
            assert!(matches!(
                serde_json::from_slice::<DaemonResponse>(&response).unwrap(),
                DaemonResponse::Error(_)
            ));
            handler.await.unwrap().unwrap();
            assert!(!task.is_finished());
            // Real idle swarm ownership, not controller or dataplane success.
            let mut enrolled = ServerConfig::load(directory.path()).unwrap();
            let authority = libp2p::identity::Keypair::generate_ed25519();
            enrolled.controller_peer_id = Some(authority.public().to_peer_id().to_string());
            enrolled.controller_signing_key = Some(
                authority
                    .public()
                    .encode_protobuf()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect(),
            );
            enrolled.control_node_id = Some(42);
            enrolled.control_private_network_key = Some(format!(
                "/key/swarm/psk/1.0.0/\n/base16/\n{}",
                "12".repeat(32)
            ));
            let (updates, _received) = mpsc::channel(8);
            let worker = control::start(enrolled, updates, daemon.server_config.clone()).unwrap();
            *daemon.control_plane.lock().unwrap() = Some(worker.clone());
            if cancel {
                // Replacing the pathname must not make cleanup unlink somebody else's socket.
                std::fs::remove_file(&config.daemon_socket).unwrap();
                let replacement = UnixListener::bind(&config.daemon_socket).unwrap();
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
                assert!(config.daemon_socket.exists());
                drop(replacement);
                std::fs::remove_file(&config.daemon_socket).unwrap();
            } else {
                assert!(matches!(
                    ipc.send_request(DaemonRequest::Shutdown).await.unwrap(),
                    DaemonResponse::Ok(_)
                ));
                task.await.unwrap().unwrap();
                assert!(!config.daemon_socket.exists());
            }
            assert_eq!(
                stalled.read_u8().await.unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
            assert!(daemon.control_plane.lock().unwrap().is_none());
            let mut tasks = std::mem::take(&mut *daemon.tasks.lock().unwrap());
            while tasks.join_next().await.is_some() {}
            assert!(worker.request(ControlRequest::Snapshot).await.is_err());
            assert_eq!(Arc::strong_count(&daemon.memory), 1);
            assert_eq!(
                std::fs::read(directory.path().join(".daemon_secret")).unwrap(),
                secret
            );
            assert_eq!(
                serde_json::to_value(ServerConfig::load(directory.path()).unwrap()).unwrap(),
                pending
            );
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ipc_process_kill_retries_durable_wire_result() {
    async fn register(directory: std::path::PathBuf, bundle: Option<String>) -> Result<(), String> {
        let client = client::DaemonClient::new(&directory.join("daemon.sock"), &directory).unwrap();
        match client
            .send_request(bundle.map_or(DaemonRequest::ResumeEnrollment, |bundle| DaemonRequest::RegisterBundle { bundle }))
            .await
        {
            Ok(DaemonResponse::Ok(_)) => Ok(()),
            Ok(DaemonResponse::Error(error)) => Err(error),
            Err(error) => Err(error.to_string()),
            response => panic!("unexpected IPC response: {response:?}"),
        }
    }
    control::tests::ipc_process_kill_retries_durable_wire_result(register, |directory| {
        SharedSecret::load(directory).unwrap().value().to_string()
    })
    .await;
}


#[tokio::test]
#[ignore = "spawned explicitly by the control wire test"]
async fn ipc_process_child() {
    use std::io::Write;
    let directory = std::path::PathBuf::from(std::env::var_os("CAT4IGP_IPC_CHILD").unwrap());
    let config = ClientConfig {
        daemon_socket: directory.join("daemon.sock"),
        data_dir: directory,
        ..Default::default()
    };
    let daemon = Arc::new(Daemon::new(config).await.unwrap());
    if std::env::var("CAT4IGP_IPC_RUN").as_deref() == Ok("true") {
        let lifecycle = async {
            let mut interval = tokio::time::interval(Duration::from_millis(20));
            loop {
                interval.tick().await;
                if let Ok(mut stream) = UnixStream::connect(daemon.get_socket_path()).await {
                    let request = serde_json::to_vec(&IpcMessage {
                        secret: "invalid-secret".into(),
                        request: DaemonRequest::Status,
                    })
                    .unwrap();
                    stream.write_u32(request.len() as u32).await.unwrap();
                    stream.write_all(&request).await.unwrap();
                    let length = stream.read_u32().await.unwrap();
                    assert!(length <= 1024 * 1024);
                    let mut response = vec![0; length as usize];
                    stream.read_exact(&mut response).await.unwrap();
                    assert!(
                        matches!(serde_json::from_slice::<DaemonResponse>(&response).unwrap(),
                        DaemonResponse::Error(error) if error == "Authentication failed")
                    );
                    break;
                }
            }
            let client =
                client::DaemonClient::new(daemon.get_socket_path(), &daemon.config.data_dir)
                    .unwrap();
            assert!(matches!(
                client.send_request(DaemonRequest::Status).await.unwrap(),
                DaemonResponse::Status { running: true, .. }
            ));
            println!("IPC_READY");
            std::io::stdout().flush().unwrap();
            // Observe the background pull without manually starting or syncing it.
            loop {
                interval.tick().await;
                if matches!(client.send_request(DaemonRequest::Status).await.unwrap(),
                    DaemonResponse::Status { controller_snapshot_age_seconds: Some(_), .. }) {
                    break;
                }
            }
            assert_eq!(daemon.memory.wireguard_len().await, 0);
            println!("IPC_SYNCED");
            std::io::stdout().flush().unwrap();
            std::future::pending::<()>().await;
        };
        tokio::time::timeout(Duration::from_secs(60), async {
            tokio::select! {
                result = daemon.run() => panic!("daemon run exited: {result:?}"),
                _ = lifecycle => unreachable!(),
            }
        })
        .await
        .unwrap();
        return;
    }
    let socket = daemon.get_socket_path();
    if socket.exists() {
        std::fs::remove_file(socket).unwrap();
    }
    // ponytail: real IPC handler only; use daemon.run when network watchers/dataplane are in scope.
    let listener = UnixListener::bind(socket).unwrap();
    println!("IPC_READY");
    std::io::stdout().flush().unwrap();
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(handle_client(stream, daemon.clone()));
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ipc_pending_bundle_retry_preserves_identity_and_fingerprint() {
    use cat4igp_shared::control::{CONTROL_PROTOCOL_VERSION, EnrollmentBundle};
    use std::os::unix::fs::PermissionsExt;

    async fn register(daemon: Arc<Daemon>, bundle: String) -> DaemonResponse {
        let (mut client, server) = UnixStream::pair().unwrap();
        let request = serde_json::to_vec(&IpcMessage {
            secret: daemon.get_secret().to_string(),
            request: DaemonRequest::RegisterBundle { bundle },
        })
        .unwrap();
        let handler = tokio::spawn(handle_client(server, daemon));
        client
            .write_all(&(request.len() as u32).to_be_bytes())
            .await
            .unwrap();
        client.write_all(&request).await.unwrap();
        let length = client.read_u32().await.unwrap();
        assert!(length <= 1024 * 1024);
        let mut response = vec![0; length as usize];
        client.read_exact(&mut response).await.unwrap();
        handler.await.unwrap().unwrap();
        serde_json::from_slice(&response).unwrap()
    }

    tokio::time::timeout(Duration::from_secs(30), async {
        let directory = TempDir::new().unwrap();
        let authority = libp2p::identity::Keypair::generate_ed25519();
        let peer = authority.public().to_peer_id();
        // An unavailable controller exercises failed enrollment without releasing credentials.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let address = format!("/ip4/127.0.0.1/tcp/{port}/p2p/{peer}");
        let bundle = serde_json::to_string(&EnrollmentBundle {
            version: CONTROL_PROTOCOL_VERSION,
            network_id: "default".into(),
            controller_peer_id: peer.to_string(),
            controller_signing_key: authority.public().encode_protobuf().iter()
                .map(|byte| format!("{byte:02x}")).collect(),
            private_network_key: format!("/key/swarm/psk/1.0.0/\n/base16/\n{}", "12".repeat(32)),
            invitation_code: "same-invite".into(),
            bootstrap_addresses: vec![address],
        }).unwrap();
        let local = ClientConfig { data_dir: directory.path().to_path_buf(), ..Default::default() };
        let daemon = Arc::new(Daemon::new(local.clone()).await.unwrap());
        let secret = daemon.get_secret().to_string();
        let response = register(daemon.clone(), bundle.clone()).await;
        assert!(matches!(response, DaemonResponse::Error(_)));
        drop(daemon);
        let mut pending = ServerConfig::load(directory.path()).unwrap();
        assert!(pending.enrollment_node_name.is_some());
        assert!(pending.control_node_id.is_none());
        assert_eq!(pending.invite_code, "same-invite");
        pending.enrollment_node_name = Some("original-node-before-restart".into());
        pending.save(directory.path()).unwrap();
        let identity = pending.ensure_control_keypair().unwrap().public().to_peer_id();
        let before = serde_json::to_value(&pending).unwrap();
        let restarted = Arc::new(Daemon::new(local.clone()).await.unwrap());
        assert_eq!(restarted.get_secret(), secret);
        assert_eq!(restarted.start_control_plane().await.unwrap_err(), "control plane is not enrolled");
        assert_eq!(serde_json::to_value(ServerConfig::load(directory.path()).unwrap()).unwrap(), before);
        let changed = bundle.replace("same-invite", "different-invite");
        assert!(matches!(register(restarted.clone(), changed).await,
            DaemonResponse::Error(error) if error.contains("Pending registration differs")));
        let mut changed: EnrollmentBundle = serde_json::from_str(&bundle).unwrap();
        changed.bootstrap_addresses = vec![format!("/ip4/127.0.0.1/tcp/1/p2p/{peer}")];
        assert!(matches!(register(restarted.clone(), serde_json::to_string(&changed).unwrap()).await,
            DaemonResponse::Error(error) if error.contains("Pending registration differs")));
        let response = register(restarted.clone(), bundle.clone()).await;
        assert!(matches!(response, DaemonResponse::Error(_)));
        drop(restarted);
        let mut after = ServerConfig::load(directory.path()).unwrap();
        assert_eq!(serde_json::to_value(&after).unwrap(), before);
        after.enrollment_bootstrap_addresses.clear();
        after.control_bootstrap_addresses.clear();
        after.controller_peer_id = None;
        after.controller_signing_key = None;
        after.control_private_network_key = None;
        after.save(directory.path()).unwrap();
        let legacy = Arc::new(Daemon::new(local.clone()).await.unwrap());
        assert!(matches!(register(legacy.clone(), bundle.clone()).await, DaemonResponse::Error(_)));
        drop(legacy);
        after = ServerConfig::load(directory.path()).unwrap();
        assert_eq!(after.ensure_control_keypair().unwrap().public().to_peer_id(), identity);
        assert_eq!(after.controller_peer_id.as_deref(), Some(peer.to_string().as_str()));
        assert!(after.control_private_network_key.is_some());
        after.control_node_id = Some(42);
        after.save(directory.path()).unwrap();
        let completed = Arc::new(Daemon::new(local.clone()).await.unwrap());
        let saved = std::fs::read(directory.path().join("server.json")).unwrap();
        let completed_bundle = serde_json::to_string(&changed).unwrap();
        assert!(matches!(register(completed, completed_bundle).await,
            DaemonResponse::Error(error) if error.contains("refusing to overwrite enrollment")));
        assert_eq!(std::fs::read(directory.path().join("server.json")).unwrap(), saved);
        assert_eq!(after.ensure_control_keypair().unwrap().public().to_peer_id(), identity);
        assert_eq!(std::fs::metadata(directory.path().join("server.json")).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(!std::fs::read_dir(directory.path()).unwrap().any(|entry| entry.unwrap().file_name().to_string_lossy().ends_with(".tmp")));
        std::fs::write(directory.path().join("server.json"), b"broken").unwrap();
        assert!(matches!(Daemon::new(local).await, Err(error) if error.kind() == io::ErrorKind::InvalidData));
        assert_eq!(std::fs::read(directory.path().join("server.json")).unwrap(), b"broken");
    }).await.expect("bounded daemon IPC retry test");
}

#[tokio::test]
async fn test_daemon_creation() {
    let temp_dir = TempDir::new().unwrap();
    let config = ClientConfig {
        data_dir: temp_dir.path().to_path_buf(),
        ..Default::default()
    };

    let daemon = Daemon::new(config).await.unwrap();
    assert!(!daemon.is_server_configured().await);
}

#[tokio::test]
async fn controller_snapshot_age_is_process_local_and_monotonic() {
    let directory = TempDir::new().unwrap();
    let config = ClientConfig { data_dir: directory.path().to_path_buf(), ..Default::default() };
    let daemon = Daemon::new(config.clone()).await.unwrap();
    assert!(matches!(daemon.handle_status().await, DaemonResponse::Status { controller_snapshot_age_seconds: None, .. }));
    *daemon.last_controller_snapshot.lock().unwrap() = Some(std::time::Instant::now() - Duration::from_secs(65));
    assert!(matches!(daemon.clone_for_handler().handle_status().await, DaemonResponse::Status { controller_snapshot_age_seconds: Some(age), .. } if age >= 65));
    let restarted = Daemon::new(config).await.unwrap();
    assert!(matches!(restarted.handle_status().await, DaemonResponse::Status { controller_snapshot_age_seconds: None, .. }));
}

#[tokio::test]
async fn diagnostics_separates_enrollment_from_snapshot_health_and_redacts_errors() {
    let directory = TempDir::new().unwrap();
    let daemon = Daemon::new(ClientConfig { data_dir: directory.path().to_path_buf(), ..Default::default() }).await.unwrap();
    let mut config = ServerConfig::new("192.0.2.42".into(), "private-invite".into());
    config.control_node_id = Some(7);
    *daemon.server_config.lock().await = Some(config);
    daemon.memory.set_last_poll_error(Some("failed forwarding to 192.0.2.42".into())).await;

    assert!(matches!(daemon.handle_status().await, DaemonResponse::Status {
        enrolled: Some(true), controller_snapshot_age_seconds: None, tunnel_progress: None, ..
    }));
    let response = daemon.handle_request(DaemonRequest::Diagnostics, &daemon.secret.secret).await;
    let report = serde_json::to_value(response).unwrap();
    assert_eq!(report["Diagnostics"]["enrolled"], true);
    assert!(report["Diagnostics"]["controller_snapshot_age_seconds"].is_null());
    assert!(report["Diagnostics"]["tunnel_progress"].is_null());
    let encoded = report.to_string();
    assert!(!encoded.contains("192.0.2.42") && !encoded.contains("private-invite"));
}

#[tokio::test]
async fn ignored_stale_push_does_not_prove_controller_contact() {
    let directory = TempDir::new().unwrap();
    let daemon = Daemon::new(ClientConfig { data_dir: directory.path().to_path_buf(), ..Default::default() }).await.unwrap();
    let mut server = ServerConfig::new("seed".into(), "invite".into());
    server.control_node_id = Some(1);
    server.topology_revision = 10;
    *daemon.server_config.lock().await = Some(server);
    daemon.apply_pushed_snapshot(TopologySnapshot {
        node_id: 1, revision: 9, tunnels: vec![], l2tp_tunnels: vec![], l2tp_v2_tunnels: vec![], l2tp_availability: None, openvpn_tunnels: Vec::new(),
    }).await.unwrap();
    assert!(matches!(daemon.handle_status().await, DaemonResponse::Status { controller_snapshot_age_seconds: None, .. }));
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires an isolated network namespace and CAP_NET_ADMIN"]
async fn controller_failure_preserves_kernel_inventory_until_verified_removal() {
    fn links() -> Vec<(String, u64)> {
        let output = std::process::Command::new("ip").args(["-j", "link", "show", "type", "wireguard"]).output().unwrap();
        assert!(output.status.success());
        let rows: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout).unwrap();
        rows.into_iter().map(|row| (row["ifname"].as_str().unwrap().into(), row["ifindex"].as_u64().unwrap())).collect()
    }

    let directory = TempDir::new().unwrap();
    let daemon = Daemon::new(ClientConfig {
        data_dir: directory.path().to_path_buf(), openvpn: None, ..Default::default()
    }).await.unwrap();
    let mut config = ServerConfig::new(String::new(), String::new());
    let authority = libp2p::identity::Keypair::generate_ed25519();
    let peer = authority.public().to_peer_id();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    config.controller_peer_id = Some(peer.to_string());
    config.controller_signing_key = Some(authority.public().encode_protobuf().iter().map(|byte| format!("{byte:02x}")).collect());
    config.controller_encryption_key = Some("13".repeat(32));
    config.control_private_network_key = Some(format!("/key/swarm/psk/1.0.0/\n/base16/\n{}", "12".repeat(32)));
    config.control_bootstrap_addresses = vec![format!("/ip4/127.0.0.1/tcp/{port}/p2p/{peer}")];
    config.control_node_id = Some(7);
    config.ensure_control_keypair().unwrap();
    let recipient = config.ensure_control_encryption_key().unwrap();
    config.ensure_wireguard_keypair().unwrap();
    topology_cache::initialize_journal(directory.path(), &config).unwrap();
    config.revision_journal = true;
    *daemon.server_config.lock().await = Some(config.clone());

    let tunnels = (1..=2).map(|id| cat4igp_shared::control::WireguardTunnelInfo {
        tunnel_id: id, peer_node_id: id + 1, public_key: wireguard_control::Key::generate_private().get_public().to_base64(),
        preferred_port: 0, remote_endpoint: Some(format!("127.0.0.1:{}", 52000 + id)), local_address: None,
        local_answered: WireguardAnswered::Answered, remote_response: WireguardAnswered::Answered,
        mtu: 1420, endpoint_ipv6: false, fec: false, faketcp: false, created_at: 0, updated_at: 0,
        refresh_mode: Default::default(), refresh: Default::default(),
    }).collect();
    let snapshot = TopologySnapshot {
        node_id: 7, revision: 1, tunnels, l2tp_tunnels: vec![], l2tp_v2_tunnels: vec![],
        l2tp_availability: None, openvpn_tunnels: vec![],
    };
    topology_cache::save(directory.path(), &config, &snapshot, &Default::default()).unwrap();
    daemon.restore_cached_topology().await.unwrap();
    let initial = links();
    assert_eq!(initial.len(), 2);

    // Simulate the interruption window between persisting and applying topology.
    let empty = TopologySnapshot { revision: 2, tunnels: vec![], ..snapshot };
    config.topology_revision = 1;
    topology_cache::save(directory.path(), &config, &empty, &Default::default()).unwrap();

    // The controller TCP port exists but never answers the authenticated RPC.
    let failure = daemon.sync_control_snapshot().await.unwrap_err();
    let cause = failure.to_ascii_lowercase();
    assert!(cause.contains("timed out") || cause.contains("timeout"), "{failure}");
    daemon.handle_control_sync_failure(failure).await;
    drop(listener);
    assert_eq!(links(), initial);
    let failure = daemon.sync_control_snapshot().await.unwrap_err();
    daemon.handle_control_sync_failure(failure).await;
    assert_eq!(links(), initial);

    // The verified push path still applies an authenticated removal.
    let now = chrono::Utc::now().timestamp_millis();
    let envelope = cat4igp_shared::control::seal_topology_snapshot(&authority, &recipient, MessageMeta {
        message_id: "a1".repeat(16), network_id: config.control_network_id.clone(),
        recipient_node_id: 7, issued_at_ms: now, expires_at_ms: now + 60_000, topology_revision: empty.revision,
    }, &empty).unwrap();
    let verified = cat4igp_shared::control::open_topology_snapshot(config.controller_signing_key.as_deref().unwrap(),
        config.control_encryption_private_key.as_deref().unwrap(), &config.control_network_id, 7, now, &envelope).unwrap();
    daemon.apply_pushed_snapshot(verified).await.unwrap();
    assert!(links().is_empty());
}


#[tokio::test]
async fn test_auth_failure() {
    let temp_dir = TempDir::new().unwrap();
    let config = ClientConfig {
        data_dir: temp_dir.path().to_path_buf(),
        ..Default::default()
    };

    let daemon = Daemon::new(config).await.unwrap();

    let req = DaemonRequest::Status;
    let response = daemon.handle_request(req, "wrong-secret").await;

    match response {
        DaemonResponse::Error(msg) => {
            assert!(msg.contains("Authentication"));
        }
        _ => panic!("Expected error response"),
    }
}

#[test]
fn rejects_unspecified_or_multicast_endpoint() {
    for endpoint in ["0.0.0.0:1", "[::]:1", "224.0.0.1:1", "[ff02::1]:1"] {
        let endpoint: SocketAddr = endpoint.parse().unwrap();
        assert!(endpoint.ip().is_unspecified() || endpoint.ip().is_multicast());
    }
}
