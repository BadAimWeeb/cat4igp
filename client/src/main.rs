mod config;
mod daemon;
mod interface;
mod network;
mod tunnel;

use clap::{Parser, Subcommand};
use daemon::client::DaemonClient;
use daemon::protocol::DaemonRequest;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "cat4igp-client")]
#[command(about = "cat4igp client daemon and CLI", long_about = None)]
struct Cli {
    /// Configuration file path
    #[arg(short, long, value_name = "FILE")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the daemon
    Daemon {
        /// Configuration file path
        #[arg(short, long, value_name = "FILE")]
        config: Option<PathBuf>,
    },

    /// Register using a sensitive JSON bundle received over a trusted channel
    RegisterBundle {
        #[arg(long, value_name = "FILE")]
        bundle: PathBuf,
    },

    /// Daemon control commands
    Status,

    /// Gracefully stop the daemon
    Stop,

    /// Generate a default configuration file
    GenConfig {
        /// Output file path
        #[arg(short, long, value_name = "FILE")]
        output: PathBuf,

        /// Generate as JSON instead of TOML
        #[arg(long)]
        json: bool,
    },

    /// Show configuration
    ShowConfig {
        /// Configuration file path
        #[arg(short, long, value_name = "FILE")]
        config: Option<PathBuf>,

        /// Output as JSON instead of TOML
        #[arg(long)]
        json: bool,
    },

    /// Provision the configured OpenVPN identity if needed and print its SHA-256 pin
    #[cfg(target_os = "linux")]
    OpenvpnFingerprint,

    /// Detect public IP
    PublicIp {
        /// IP family (ipv4, ipv6, or both)
        family: Option<String>,

        /// Detect NAT type
        #[arg(long)]
        nat: bool,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    let config_path = cli
        .config
        .clone()
        .unwrap_or_else(|| PathBuf::from("/etc/cat4igp/client.toml"));

    match cli.command {
        Some(Commands::Daemon { config: cmd_config }) => {
            let config_path = cmd_config.unwrap_or(config_path);
            let client_config = if config_path.exists() {
                config::ClientConfig::from_file(&config_path)?
            } else {
                println!("Configuration file not found: {:?}", config_path);
                config::ClientConfig::default()
            };

            start_daemon(client_config, config_path).await?;
        }

        #[cfg(target_os = "linux")]
        Some(Commands::OpenvpnFingerprint) => {
            let client_config = config::ClientConfig::from_file(&config_path)?;
            let openvpn = client_config.openvpn.ok_or("no [openvpn] section in client configuration")?;
            println!("{}", tunnel::openvpn::identity::provision(&openvpn, &client_config.data_dir)?.pin);
        }

        Some(Commands::RegisterBundle { bundle }) => {
            let client_config = if config_path.exists() {
                config::ClientConfig::from_file(&config_path)?
            } else {
                config::ClientConfig::default()
            };

            let client = DaemonClient::new(&client_config.daemon_socket, &client_config.data_dir)?;

            use std::io::Read;
            let mut contents = String::new();
            std::fs::File::open(bundle)?
                .take(16 * 1024 + 1)
                .read_to_string(&mut contents)?;
            config::ServerConfig::from_bundle(&contents)?;
            let request = DaemonRequest::RegisterBundle { bundle: contents };

            match client.send_request(request).await? {
                daemon::protocol::DaemonResponse::Ok(msg) => {
                    println!("✓ {}", msg.unwrap_or("Registered successfully".to_string()));
                }
                daemon::protocol::DaemonResponse::Error(e) => {
                    eprintln!("✗ Error: {}", e);
                    std::process::exit(1);
                }
                _ => {
                    eprintln!("✗ Unexpected response");
                    std::process::exit(1);
                }
            }
        }

        Some(command @ (Commands::Status | Commands::Stop)) => {
            let client_config = if config_path.exists() {
                config::ClientConfig::from_file(&config_path)?
            } else {
                config::ClientConfig::default()
            };

            let client = DaemonClient::new(&client_config.daemon_socket, &client_config.data_dir)?;

            let request = if matches!(command, Commands::Stop) {
                DaemonRequest::Shutdown
            } else {
                DaemonRequest::Status
            };
            match client.send_request(request).await? {
                daemon::protocol::DaemonResponse::Ok(message) => {
                    println!("✓ {}", message.unwrap_or_default());
                }
                daemon::protocol::DaemonResponse::Status {
                    running,
                    server_configured,
                    node_key_present,
                    controller_snapshot_age_seconds,
                    message,
                } => {
                    println!("Daemon Status:");
                    println!("  Running: {}", if running { "Yes" } else { "No" });
                    println!(
                        "  Server Configured: {}",
                        if server_configured { "Yes" } else { "No" }
                    );
                    println!(
                        "  Node Key Present: {}",
                        if node_key_present { "Yes" } else { "No" }
                    );
                    match controller_snapshot_age_seconds {
                        Some(age) => println!("  Controller Snapshot Age Seconds: {age}"),
                        None => println!("  Controller Snapshot Age Seconds: Unknown"),
                    }
                    if let Some(msg) = message {
                        println!("  Message: {}", msg);
                    }
                }
                daemon::protocol::DaemonResponse::Error(e) => {
                    eprintln!("✗ Error: {}", e);
                    std::process::exit(1);
                }
                _ => {
                    eprintln!("✗ Unexpected response");
                    std::process::exit(1);
                }
            }
        }

        Some(Commands::GenConfig { output, json }) => {
            let default_config = config::ClientConfig::default();
            if json {
                let content = default_config.to_json()?;
                std::fs::write(&output, content)?;
                println!("Generated JSON configuration to {:?}", output);
            } else {
                default_config.save_to_file(&output)?;
                println!("Generated TOML configuration to {:?}", output);
            }
        }

        Some(Commands::ShowConfig {
            config: cmd_config,
            json,
        }) => {
            let config_path = cmd_config.unwrap_or(config_path);
            let client_config = if config_path.exists() {
                config::ClientConfig::from_file(&config_path)?
            } else {
                config::ClientConfig::default()
            };

            if json {
                println!("{}", client_config.to_json()?);
            } else {
                println!("{}", toml::to_string_pretty(&client_config)?);
            }
        }

        Some(Commands::PublicIp { family, nat }) => {
            let mut detector = network::public_ip::PublicIpDetector::new();

            // Initialize detector by fetching STUN server lists
            if let Err(e) = detector.init().await {
                eprintln!("Failed to initialize STUN detector: {}", e);
                std::process::exit(1);
            }

            if nat {
                // Detect NAT type
                match family.as_deref() {
                    Some("ipv4") | Some("IPv4") | Some("4") => {
                        match detector.detect_nat_type_ipv4().await {
                            Ok(nat_type) => println!("NAT Type (IPv4): {:?}", nat_type),
                            Err(e) => eprintln!("Error: {}", e),
                        }
                    }
                    Some("ipv6") | Some("IPv6") | Some("6") => {
                        match detector.detect_nat_type_ipv6().await {
                            Ok(nat_type) => println!("NAT Type (IPv6): {:?}", nat_type),
                            Err(e) => eprintln!("Error: {}", e),
                        }
                    }
                    None | Some("both") | Some("all") => {
                        match detector.detect_nat_type_ipv4().await {
                            Ok(nat_type) => println!("NAT Type (IPv4): {:?}", nat_type),
                            Err(e) => eprintln!("IPv4 NAT Error: {}", e),
                        }
                        match detector.detect_nat_type_ipv6().await {
                            Ok(nat_type) => println!("NAT Type (IPv6): {:?}", nat_type),
                            Err(e) => eprintln!("IPv6 NAT Error: {}", e),
                        }
                    }
                    Some(family) => {
                        eprintln!("Unknown family: {}. Use 'ipv4', 'ipv6', or 'both'", family);
                    }
                }
            } else {
                // Detect public IP
                match family.as_deref() {
                    Some("ipv4") | Some("IPv4") | Some("4") => {
                        match detector.detect_public_ipv4().await {
                            Ok(ip) => println!("Public IPv4: {}", ip),
                            Err(e) => eprintln!("Error: {}", e),
                        }
                    }
                    Some("ipv6") | Some("IPv6") | Some("6") => {
                        match detector.detect_public_ipv6().await {
                            Ok(ip) => println!("Public IPv6: {}", ip),
                            Err(e) => eprintln!("Error: {}", e),
                        }
                    }
                    None | Some("both") | Some("all") => {
                        match detector.detect_public_ipv4().await {
                            Ok(ip) => println!("Public IPv4: {}", ip),
                            Err(e) => eprintln!("IPv4 Error: {}", e),
                        }
                        match detector.detect_public_ipv6().await {
                            Ok(ip) => println!("Public IPv6: {}", ip),
                            Err(e) => eprintln!("IPv6 Error: {}", e),
                        }
                    }
                    Some(family) => {
                        eprintln!("Unknown family: {}. Use 'ipv4', 'ipv6', or 'both'", family);
                    }
                }
            }
        }

        None => {
            // Default to daemon mode
            let client_config = if config_path.exists() {
                config::ClientConfig::from_file(&config_path)?
            } else {
                config::ClientConfig::default()
            };

            start_daemon(client_config, config_path).await?;
        }
    }

    Ok(())
}

async fn start_daemon(
    config: config::ClientConfig,
    config_path: PathBuf,
) -> Result<(), Box<dyn std::error::Error>> {
    println!("Starting cat4igp client daemon...");
    println!("Configuration:");
    println!("  Daemon socket: {:?}", config.daemon_socket);
    println!("  Data directory: {:?}", config.data_dir);
    println!(
        "  UDP port range: {}..{} (exclusive)",
        config.port_range.min, config.port_range.max
    );
    println!("  TCP port range: {}..{} (exclusive)", config.tcp_port_range.min, config.tcp_port_range.max);

    if let Some(hostname) = &config.public_hostname_ipv4 {
        println!("  Public IPv4 hostname: {}", hostname);
    }
    if let Some(hostname) = &config.public_hostname_ipv6 {
        println!("  Public IPv6 hostname: {}", hostname);
    }

    let daemon = daemon::Daemon::new_with_config_path(config, Some(config_path)).await?;
    println!("✓ Daemon initialized");

    if daemon.is_server_configured().await {
        println!("✓ Server is configured");
    } else {
        println!("⚠ Server not configured - waiting for CLI commands");
    }

    println!("Daemon is running...");

    // Run the daemon's Unix socket server
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    daemon.run_until_shutdown(async {
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
    }).await?;

    Ok(())
}
