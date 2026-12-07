mod config;
mod daemon;
mod enrollment_link;
mod interface;
mod network;
mod tunnel;

use clap::{ArgGroup, Parser, Subcommand};
use daemon::client::DaemonClient;
use daemon::protocol::DaemonRequest;
use std::ffi::OsString;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "cat4igp-client")]
#[command(about = "cat4igp client daemon and CLI", long_about = None, arg_required_else_help = true)]
struct Cli {
    /// Configuration file path
    #[arg(short, long, value_name = "FILE")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the daemon
    Daemon {
        /// Configuration file path
        #[arg(short, long, value_name = "FILE")]
        config: Option<PathBuf>,
    },

    /// Register using an enrollment bundle or resume pending enrollment
    #[command(group(ArgGroup::new("source").required(true).args(["bundle", "url", "resume"])))]
    RegisterBundle {
        /// Read a sensitive JSON bundle from a local file
        #[arg(long, value_name = "FILE")]
        bundle: Option<PathBuf>,
        /// Retrieve an encrypted HTTPS bundle link (use - to read the link from stdin)
        #[arg(long, value_name = "URL")]
        url: Option<OsString>,
        /// Retry enrollment with the pending bundle already saved by the daemon
        #[arg(long)]
        resume: bool,
    },

    /// Show enrollment, snapshot health, and tunnel progress
    Status,

    /// Export a redacted diagnostic report as JSON on stdout
    Diagnostics,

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
        Commands::Daemon { config: cmd_config } => {
            let config_path = cmd_config.unwrap_or(config_path);
            let client_config = if config_path.exists() {
                config::ClientConfig::from_file(&config_path)?
            } else {
                println!("Configuration file not found: {:?}", config_path);
                config::ClientConfig::default()
            };

            start_daemon(client_config, config_path).await?;
        }

        Commands::RegisterBundle { bundle, url, resume } => {
            let client_config = if config_path.exists() {
                config::ClientConfig::from_file(&config_path)?
            } else {
                config::ClientConfig::default()
            };

            let client = DaemonClient::new(&client_config.daemon_socket, &client_config.data_dir)?;

            let request = if resume {
                DaemonRequest::ResumeEnrollment
            } else {
                let contents = if let Some(bundle) = bundle {
                    use std::io::Read;
                    let mut contents = String::new();
                    std::fs::File::open(bundle)?
                        .take(16 * 1024 + 1)
                        .read_to_string(&mut contents)?;
                    contents
                } else {
                    match client.send_request(DaemonRequest::Status).await? {
                        daemon::protocol::DaemonResponse::Status { enrolled: Some(true), .. } =>
                            return Err("Already enrolled; the enrollment link was not redeemed".into()),
                        daemon::protocol::DaemonResponse::Status { running: true, .. } => {},
                        _ => return Err("Daemon is not ready; the enrollment link was not redeemed".into()),
                    }
                    enrollment_link::retrieve(url.expect("clap requires an enrollment source")).await?
                };
                config::ServerConfig::from_bundle(&contents)?;
                DaemonRequest::RegisterBundle { bundle: contents }
            };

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

        command @ (Commands::Status | Commands::Diagnostics | Commands::Stop) => {
            let client_config = if config_path.exists() {
                config::ClientConfig::from_file(&config_path)?
            } else {
                config::ClientConfig::default()
            };

            let client = DaemonClient::new(&client_config.daemon_socket, &client_config.data_dir)?;

            let request = match command {
                Commands::Stop => DaemonRequest::Shutdown,
                Commands::Diagnostics => DaemonRequest::Diagnostics,
                _ => DaemonRequest::Status,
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
                    enrolled,
                    tunnel_progress,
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
                    println!("  Enrollment: {}", match enrolled {
                        Some(true) => "Enrolled",
                        Some(false) => "Not enrolled",
                        None => "Unknown",
                    });
                    if let Some(progress) = tunnel_progress {
                        progress.print_status();
                    } else {
                        println!("  WireGuard proposal progress: Unknown (no progress data from the daemon)");
                    }
                    if let Some(msg) = message {
                        println!("  Message: {}", msg);
                    }
                }
                report @ daemon::protocol::DaemonResponse::Diagnostics { .. } => {
                    println!("{}", serde_json::to_string_pretty(&report)?);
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

        Commands::GenConfig { output, json } => {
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

        Commands::ShowConfig { config: cmd_config, json } => {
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

        Commands::PublicIp { family, nat } => {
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
