use rand::RngExt;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::Path;

/// Request sent from CLI to daemon
#[derive(Clone, Serialize, Deserialize)]
pub enum DaemonRequest {
    /// Get daemon status
    Status,
    /// Export only allowlisted, redacted health fields.
    Diagnostics,
    /// Trusted operator bundle; never include contents in diagnostics.
    RegisterBundle { bundle: String },
    /// Retry the saved pending identity without fetching another bundle.
    ResumeEnrollment,
    /// Restart the daemon
    Restart,
    /// Shutdown the daemon
    Shutdown,
    /// Get daemon configuration
    GetConfig,
    /// Modify supplied hostnames; an empty string clears the corresponding hostname.
    ModifyConfig {
        public_hostname_ipv4: Option<String>,
        public_hostname_ipv6: Option<String>,
    },
}

/// Response sent from daemon to CLI
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DaemonResponse {
    /// Success with optional message
    Ok(Option<String>),
    /// Error with message
    Error(String),
    /// Status information
    Status {
        running: bool,
        server_configured: bool,
        node_key_present: bool,
        /// Seconds since the last verified, non-rollback controller snapshot pull.
        #[serde(default)]
        controller_snapshot_age_seconds: Option<u64>,
        #[serde(default)]
        enrolled: Option<bool>,
        #[serde(default)]
        tunnel_progress: Option<super::tunnel_progress::TunnelProgressReport>,
        message: Option<String>,
    },
    Diagnostics {
        schema_version: u8,
        client_version: String,
        controller_version: Option<String>,
        enrolled: bool,
        controller_snapshot_age_seconds: Option<u64>,
        tunnel_progress: Option<super::tunnel_progress::RedactedTunnelProgress>,
    },
    /// Server configuration details
    ServerConfig {
        address: String,
        invite_code: String,
        registered: bool,
    },
    /// Daemon configuration details
    Config(serde_json::Value),
}

/// Shared secret for CLI-daemon authentication
pub struct SharedSecret {
    pub secret: String,
}

impl SharedSecret {
    /// Create a new shared secret
    pub fn generate() -> String {
        const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ\
                                  abcdefghijklmnopqrstuvwxyz\
                                  0123456789";
        let mut rng = rand::rng();
        (0..32)
            .map(|_| {
                let idx = rng.random_range(0..CHARSET.len());
                CHARSET[idx] as char
            })
            .collect()
    }

    /// Load shared secret from file
    pub fn load(data_dir: &Path) -> io::Result<Self> {
        let secret_path = data_dir.join(".daemon_secret");
        if !secret_path.exists() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Daemon secret not found",
            ));
        }
        let secret = fs::read_to_string(secret_path)?;
        Ok(SharedSecret {
            secret: secret.trim().to_string(),
        })
    }

    /// Save shared secret to file
    pub fn save(&self, data_dir: &Path) -> io::Result<()> {
        fs::create_dir_all(data_dir)?;
        let secret_path = data_dir.join(".daemon_secret");
        fs::write(&secret_path, &self.secret)?;
        // Ensure restrictive permissions (owner read/write only)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let permissions = fs::Permissions::from_mode(0o600);
            fs::set_permissions(&secret_path, permissions)?;
        }
        Ok(())
    }

    /// Verify a secret matches
    pub fn verify(&self, secret: &str) -> bool {
        // Constant-time comparison
        self.secret.as_bytes().len() == secret.as_bytes().len()
            && self
                .secret
                .as_bytes()
                .iter()
                .zip(secret.as_bytes().iter())
                .fold(0, |acc, (a, b)| acc | (a ^ b))
                == 0
    }

    /// Get the secret value
    pub fn value(&self) -> &str {
        &self.secret
    }
}

#[cfg(test)]
#[path = "protocol_test.rs"]
mod tests;
