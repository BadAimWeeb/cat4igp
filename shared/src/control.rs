use crate::custom_type::WireguardAnswered;
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use libp2p::identity;
use rand08::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

mod openvpn;
pub use openvpn::{OpenvpnDevice, OpenvpnEndpoint, OpenvpnFingerprint, OpenvpnTransport, OpenvpnTunnelInfo, OPENVPN_DEFAULT_MTU, OPENVPN_MTU_RANGE};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct OpenvpnReachableAddress {
    pub ip: std::net::IpAddr,
    pub configured: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct OpenvpnReachability {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<OpenvpnReachableAddress>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<OpenvpnReachableAddress>,
}

pub const CONTROL_PROTOCOL_VERSION: u16 = 1;
/// Supported provisioning features. Missing fields are unsupported, never inferred.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct FeatureSupport {
    pub wireguard: bool,
    pub l2tp_v2: bool,
    pub l2tp_v3: bool,
    pub faketcp: bool,
    pub fec: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub refresh_proxy: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub refresh_dual_link: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub wireguard_stats: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub wireguard_extended_answers: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub wireguard_port_rotation: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub openvpn: Option<OpenvpnSupport>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub openvpn_dns: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub openvpn_reachability: Option<OpenvpnReachability>,
}

/// One OpenVPN capability: the controller can provision it, or a client can
/// operate it with this public certificate fingerprint.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "role", rename_all = "snake_case", deny_unknown_fields)]
pub enum OpenvpnSupport {
    Controller,
    Client { fingerprint: OpenvpnFingerprint },
}

impl FeatureSupport {
    pub fn openvpn_fingerprint(self) -> Option<OpenvpnFingerprint> {
        match self.openvpn {
            Some(OpenvpnSupport::Client { fingerprint }) => Some(fingerprint),
            _ => None,
        }
    }
    /// Features understood by the controller, independently of client backends.
    pub fn server() -> Self {
        Self { wireguard: true, l2tp_v2: true, l2tp_v3: true, faketcp: true, fec: true, refresh_proxy: true, refresh_dual_link: true, wireguard_stats: true, wireguard_extended_answers: true, wireguard_port_rotation: true, openvpn: Some(OpenvpnSupport::Controller), openvpn_dns: true, openvpn_reachability: None }
    }

    pub fn supports(&self, required: Self) -> bool {
        (!required.wireguard || self.wireguard) && (!required.l2tp_v2 || self.l2tp_v2)
            && (!required.l2tp_v3 || self.l2tp_v3) && (!required.faketcp || self.faketcp)
            && (!required.fec || self.fec) && (!required.refresh_proxy || self.refresh_proxy)
            && (!required.refresh_dual_link || self.refresh_dual_link)
            && (required.openvpn.is_none() || self.openvpn.is_some())
    }
}

// ponytail: empty-capability reports only; add tested backend tuples and a leader-fenced exchange before provisioning.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct L2tpCapabilityReport {
    pub version: u8,
    pub network_id: String,
    pub node_id: i32,
    pub peer_id: String,
    pub nonce: String,
    pub supported: Vec<String>,
}

impl L2tpCapabilityReport {
    fn signing_bytes(&self) -> Result<Vec<u8>, &'static str> {
        if self.version != 1 || self.network_id.is_empty() || self.network_id.len() > 128
            || self.node_id <= 0 || self.peer_id.len() > 128
            || self.peer_id.parse::<libp2p::PeerId>().is_err()
            || self.nonce.len() != 64 || !self.nonce.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            || !self.supported.is_empty() {
            return Err("invalid L2TP capability report");
        }
        serde_json::to_vec(&("cat4igp/l2tp-capabilities/v1", self)).map_err(|_| "invalid L2TP capability report")
    }

    pub fn sign(&self, key: &identity::Keypair) -> Result<Vec<u8>, &'static str> {
        if key.public().to_peer_id().to_string() != self.peer_id { return Err("capability identity mismatch"); }
        key.sign(&self.signing_bytes()?).map_err(|_| "capability signing failed")
    }

    pub fn verify(&self, key: &identity::PublicKey, network_id: &str, node_id: i32, peer: &libp2p::PeerId, nonce: &str, signature: &[u8]) -> bool {
        self.network_id == network_id && self.node_id == node_id && self.peer_id == peer.to_string()
            && self.nonce == nonce && key.to_peer_id() == *peer && signature.len() <= 512
            && self.signing_bytes().is_ok_and(|bytes| key.verify(&bytes, signature))
    }
}

pub fn topology_topic(network_id: &str, node_id: i32) -> String {
    format!("/cat4igp/topology/v1/{network_id}/{node_id}")
}

/// Sensitive credentials an operator gives a new client over a trusted channel.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentBundle {
    pub version: u16,
    pub bootstrap_addresses: Vec<String>,
    pub controller_peer_id: String,
    pub controller_signing_key: String,
    pub network_id: String,
    pub private_network_key: String,
    pub invitation_code: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MessageMeta {
    /// 16 random bytes encoded as 32 lowercase hexadecimal characters.
    pub message_id: String,
    pub network_id: String,
    pub recipient_node_id: i32,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
    pub topology_revision: i64,
}

impl MessageMeta {
    pub fn validate(&self, now_ms: i64) -> Result<(), &'static str> {
        if self.message_id.len() != 32
            || !self
                .message_id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err("invalid message id");
        }
        if self.network_id.is_empty() || self.recipient_node_id <= 0 {
            return Err("invalid recipient");
        }
        if self.issued_at_ms > self.expires_at_ms
            || self
                .expires_at_ms
                .checked_sub(self.issued_at_ms)
                .is_none_or(|age| age > 60_000)
            || self.issued_at_ms > now_ms.saturating_add(30_000)
            || now_ms > self.expires_at_ms
        {
            return Err("expired message");
        }
        if self.topology_revision < 0 {
            return Err("invalid topology revision");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct EncryptedEnvelope {
    pub meta: MessageMeta,
    pub ephemeral_public_key: String,
    pub nonce: String,
    pub ciphertext: String,
    pub signature: String,
}

#[derive(Serialize)]
struct UnsignedEnvelope<'a> {
    meta: &'a MessageMeta,
    ephemeral_public_key: &'a str,
    nonce: &'a str,
    ciphertext: &'a str,
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn hex_decode(value: &str, length: usize) -> Result<Vec<u8>, &'static str> {
    if value.len() != length * 2 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("invalid envelope encoding");
    }
    (0..value.len())
        .step_by(2)
        .map(|index| {
            u8::from_str_radix(&value[index..index + 2], 16)
                .map_err(|_| "invalid envelope encoding")
        })
        .collect()
}

fn envelope_bytes(envelope: &EncryptedEnvelope) -> Result<Vec<u8>, &'static str> {
    serde_json::to_vec(&UnsignedEnvelope {
        meta: &envelope.meta,
        ephemeral_public_key: &envelope.ephemeral_public_key,
        nonce: &envelope.nonce,
        ciphertext: &envelope.ciphertext,
    })
    .map_err(|_| "failed to encode envelope")
}

/// Verify immutable recipient ciphertext without possessing the recipient's secret.
pub fn verify_topology_relay(
    signing: &identity::PublicKey,
    network: &str,
    now_ms: i64,
    payload: &[u8],
) -> Result<EncryptedEnvelope, &'static str> {
    if payload.len() > 64 * 1024 {
        return Err("relay payload exceeds limit");
    }
    let envelope: EncryptedEnvelope =
        serde_json::from_slice(payload).map_err(|_| "invalid relay envelope")?;
    envelope.meta.validate(now_ms)?;
    if envelope.meta.network_id != network {
        return Err("wrong relay network");
    }
    hex_decode(&envelope.ephemeral_public_key, 32)?;
    hex_decode(&envelope.nonce, 12)?;
    if envelope.ciphertext.len() < 32 {
        return Err("invalid relay ciphertext");
    }
    hex_decode(&envelope.ciphertext, envelope.ciphertext.len() / 2)?;
    if !signing.verify(
        &envelope_bytes(&envelope)?,
        &hex_decode(&envelope.signature, 64)?,
    ) {
        return Err("invalid relay signature");
    }
    Ok(envelope)
}

fn key(shared_secret: x25519_dalek::SharedSecret, purpose: &[u8]) -> Result<[u8; 32], &'static str> {
    if !shared_secret.was_contributory() {
        return Err("invalid X25519 public key");
    }
    let mut output = [0; 32];
    Hkdf::<Sha256>::new(Some(b"cat4igp/control/v1"), shared_secret.as_bytes())
        .expand(purpose, &mut output)
        .map_err(|_| "failed to derive envelope key")?;
    Ok(output)
}

/// Reject malformed and low-order X25519 public keys before trusting them.
pub fn validate_encryption_public_key(public_key: &str) -> Result<(), &'static str> {
    let public: [u8; 32] = hex_decode(public_key, 32)?
        .try_into()
        .map_err(|_| "invalid envelope encoding")?;
    let shared = x25519_dalek::StaticSecret::from([0x42; 32])
        .diffie_hellman(&x25519_dalek::PublicKey::from(public));
    if !shared.was_contributory() {
        return Err("invalid X25519 public key");
    }
    Ok(())
}

pub fn seal_topology_snapshot(
    signing_key: &identity::Keypair,
    recipient_encryption_key: &str,
    meta: MessageMeta,
    snapshot: &TopologySnapshot,
) -> Result<EncryptedEnvelope, &'static str> {
    let recipient: [u8; 32] = hex_decode(recipient_encryption_key, 32)?
        .try_into()
        .map_err(|_| "invalid envelope encoding")?;
    let ephemeral = x25519_dalek::StaticSecret::random_from_rng(rand08::rngs::OsRng);
    let ephemeral_public = x25519_dalek::PublicKey::from(&ephemeral);
    let mut nonce = [0; 12];
    rand08::rngs::OsRng.fill_bytes(&mut nonce);
    let mut envelope = EncryptedEnvelope {
        meta,
        ephemeral_public_key: hex_encode(ephemeral_public.as_bytes()),
        nonce: hex_encode(&nonce),
        ciphertext: String::new(),
        signature: String::new(),
    };
    let aad = envelope_bytes(&envelope)?;
    let cipher = ChaCha20Poly1305::new(
        (&key(
            ephemeral.diffie_hellman(&x25519_dalek::PublicKey::from(recipient)),
            b"topology",
        )?)
            .into(),
    );
    envelope.ciphertext = hex_encode(
        &cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &serde_json::to_vec(snapshot).map_err(|_| "failed to encode snapshot")?,
                    aad: &aad,
                },
            )
            .map_err(|_| "failed to encrypt snapshot")?,
    );
    envelope.signature = hex_encode(
        &signing_key
            .sign(&envelope_bytes(&envelope)?)
            .map_err(|_| "failed to sign envelope")?,
    );
    Ok(envelope)
}

pub fn open_topology_snapshot(
    controller_signing_key: &str,
    recipient_private_key: &str,
    expected_network_id: &str,
    expected_node_id: i32,
    now_ms: i64,
    envelope: &EncryptedEnvelope,
) -> Result<TopologySnapshot, &'static str> {
    envelope.meta.validate(now_ms)?;
    if envelope.meta.network_id != expected_network_id
        || envelope.meta.recipient_node_id != expected_node_id
    {
        return Err("unexpected recipient");
    }
    let signing = identity::PublicKey::try_decode_protobuf(&hex_decode(
        controller_signing_key,
        controller_signing_key.len() / 2,
    )?)
    .map_err(|_| "invalid controller signing key")?;
    let signature = hex_decode(&envelope.signature, 64)?;
    if !signing.verify(&envelope_bytes(envelope)?, &signature) {
        return Err("invalid envelope signature");
    }
    let private: [u8; 32] = hex_decode(recipient_private_key, 32)?
        .try_into()
        .map_err(|_| "invalid envelope encoding")?;
    let ephemeral: [u8; 32] = hex_decode(&envelope.ephemeral_public_key, 32)?
        .try_into()
        .map_err(|_| "invalid envelope encoding")?;
    let nonce = hex_decode(&envelope.nonce, 12)?;
    let ciphertext = hex_decode(&envelope.ciphertext, envelope.ciphertext.len() / 2)?;
    let aad = serde_json::to_vec(&UnsignedEnvelope {
        meta: &envelope.meta,
        ephemeral_public_key: &envelope.ephemeral_public_key,
        nonce: &envelope.nonce,
        ciphertext: "",
    })
    .map_err(|_| "failed to encode envelope")?;
    let cipher = ChaCha20Poly1305::new(
        (&key(
            x25519_dalek::StaticSecret::from(private)
                .diffie_hellman(&x25519_dalek::PublicKey::from(ephemeral)),
            b"topology",
        )?)
            .into(),
    );
    serde_json::from_slice(
        &cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| "failed to decrypt snapshot")?,
    )
    .map_err(|_| "invalid snapshot")
    .and_then(|snapshot: TopologySnapshot| {
        if snapshot.node_id != envelope.meta.recipient_node_id
            || snapshot.revision != envelope.meta.topology_revision
        {
            return Err("snapshot metadata mismatch");
        }
        Ok(snapshot)
    })
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct EnrollmentRequest {
    /// Empty legacy IDs are durably scoped to the authenticated client identity.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub request_id: String,
    pub node_name: String,
    pub invitation_code: String,
    pub client_peer_id: String,
    pub client_signing_key: String,
    pub client_encryption_key: String,
    pub wireguard_public_key: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct EnrollmentResponse {
    pub node_id: i32,
    pub topology_revision: i64,
    pub network_id: String,
    pub controller_signing_key: String,
    pub controller_encryption_key: String,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RefreshMode { #[default] Current, Proxy, DualLink }

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct RefreshState {
    pub active_generation: u64,
    pub active_slot: u8,
    pub next_generation: u64,
    pub pending: Option<RefreshPending>,
}
impl Default for RefreshState {
    fn default() -> Self { Self { active_generation: 0, active_slot: 0, next_generation: 1, pending: None } }
}
fn is_default_refresh(value: &RefreshState) -> bool { *value == RefreshState::default() }
fn is_current_mode(value: &RefreshMode) -> bool { *value == RefreshMode::Current }

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct RefreshPending {
    pub generation: u64,
    pub slot: u8,
    pub local_offer: Option<RefreshOffer>,
    pub remote_offer: Option<RefreshOffer>,
    pub local_ready: bool,
    pub remote_ready: bool,
    pub committed: bool,
    pub local_switched: bool,
    pub remote_switched: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rolling_back: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local_rolled_back: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub remote_rolled_back: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct RefreshOffer { pub endpoint: String, pub public_key: String }

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RefreshStage { Offer, Ready, Switched, Abort, RolledBack }

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct RefreshAnswer { pub generation: u64, pub stage: RefreshStage, pub offer: Option<RefreshOffer> }

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct WireguardTunnelInfo {
    pub tunnel_id: i32,
    pub peer_node_id: i32,
    pub public_key: String,
    pub preferred_port: u16,
    pub remote_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_address: Option<std::net::Ipv4Addr>,
    pub local_answered: WireguardAnswered,
    pub remote_response: WireguardAnswered,
    pub mtu: i32,
    pub endpoint_ipv6: bool,
    pub fec: bool,
    pub faketcp: bool,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default, skip_serializing_if = "is_current_mode")]
    pub refresh_mode: RefreshMode,
    #[serde(default, skip_serializing_if = "is_default_refresh")]
    pub refresh: RefreshState,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct L2tpTunnelInfo {
    pub tunnel_id: i32,
    pub peer_node_id: i32,
    pub local_endpoint: String,
    pub remote_endpoint: String,
    pub local_port: u16,
    pub remote_port: u16,
    pub local_session_id: u32,
    pub remote_session_id: u32,
    pub local_cookie: String,
    pub remote_cookie: String,
    pub security_mode: String,
    pub wireguard_tunnel_id: Option<i32>,
    pub mtu: i32,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct L2tpV2TunnelInfo {
    pub tunnel_id: i32,
    pub peer_node_id: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wireguard_tunnel_id: Option<i32>,
    pub local_endpoint: String,
    pub remote_endpoint: String,
    pub local_port: u16,
    pub remote_port: u16,
    pub local_address: String,
    pub remote_address: String,
    pub secret: String,
    pub mtu: u32,
    pub initiator: bool,
}

impl std::fmt::Debug for L2tpV2TunnelInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("L2tpV2TunnelInfo")
            .field("tunnel_id", &self.tunnel_id)
            .field("peer_node_id", &self.peer_node_id)
            .field("secret", &"[redacted]")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct L2tpAvailability {
    pub v2: bool,
    pub v3: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct TopologySnapshot {
    pub node_id: i32,
    pub revision: i64,
    pub tunnels: Vec<WireguardTunnelInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub l2tp_tunnels: Vec<L2tpTunnelInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub l2tp_v2_tunnels: Vec<L2tpV2TunnelInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub l2tp_availability: Option<L2tpAvailability>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub openvpn_tunnels: Vec<OpenvpnTunnelInfo>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TunnelAnswer {
    pub tunnel_id: i32,
    pub decline_type: Option<i16>,
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh: Option<RefreshAnswer>,
}

pub fn seal_tunnel_answer(
    signing_key: &identity::Keypair,
    controller_encryption_key: &str,
    meta: MessageMeta,
    answer: &TunnelAnswer,
) -> Result<EncryptedEnvelope, &'static str> {
    let recipient: [u8; 32] = hex_decode(controller_encryption_key, 32)?
        .try_into()
        .map_err(|_| "invalid envelope encoding")?;
    let ephemeral = x25519_dalek::StaticSecret::random_from_rng(rand08::rngs::OsRng);
    let ephemeral_public = x25519_dalek::PublicKey::from(&ephemeral);
    let mut nonce = [0; 12];
    rand08::rngs::OsRng.fill_bytes(&mut nonce);
    let mut envelope = EncryptedEnvelope {
        meta,
        ephemeral_public_key: hex_encode(ephemeral_public.as_bytes()),
        nonce: hex_encode(&nonce),
        ciphertext: String::new(),
        signature: String::new(),
    };
    let aad = envelope_bytes(&envelope)?;
    let cipher = ChaCha20Poly1305::new(
        (&key(
            ephemeral.diffie_hellman(&x25519_dalek::PublicKey::from(recipient)),
            b"tunnel-answer",
        )?)
            .into(),
    );
    envelope.ciphertext = hex_encode(
        &cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &serde_json::to_vec(answer)
                        .map_err(|_| "failed to encode tunnel answer")?,
                    aad: &aad,
                },
            )
            .map_err(|_| "failed to encrypt tunnel answer")?,
    );
    envelope.signature = hex_encode(
        &signing_key
            .sign(&envelope_bytes(&envelope)?)
            .map_err(|_| "failed to sign envelope")?,
    );
    Ok(envelope)
}

pub fn open_tunnel_answer(
    client_signing_key: &str,
    controller_private_key: &str,
    expected_network_id: &str,
    expected_node_id: i32,
    now_ms: i64,
    envelope: &EncryptedEnvelope,
) -> Result<TunnelAnswer, &'static str> {
    envelope.meta.validate(now_ms)?;
    if envelope.meta.network_id != expected_network_id
        || envelope.meta.recipient_node_id != expected_node_id
    {
        return Err("unexpected recipient");
    }
    let signing = identity::PublicKey::try_decode_protobuf(&hex_decode(
        client_signing_key,
        client_signing_key.len() / 2,
    )?)
    .map_err(|_| "invalid client signing key")?;
    if !signing.verify(
        &envelope_bytes(envelope)?,
        &hex_decode(&envelope.signature, 64)?,
    ) {
        return Err("invalid envelope signature");
    }
    let private: [u8; 32] = hex_decode(controller_private_key, 32)?
        .try_into()
        .map_err(|_| "invalid envelope encoding")?;
    let ephemeral: [u8; 32] = hex_decode(&envelope.ephemeral_public_key, 32)?
        .try_into()
        .map_err(|_| "invalid envelope encoding")?;
    let nonce = hex_decode(&envelope.nonce, 12)?;
    let ciphertext = hex_decode(&envelope.ciphertext, envelope.ciphertext.len() / 2)?;
    let aad = serde_json::to_vec(&UnsignedEnvelope {
        meta: &envelope.meta,
        ephemeral_public_key: &envelope.ephemeral_public_key,
        nonce: &envelope.nonce,
        ciphertext: "",
    })
    .map_err(|_| "failed to encode envelope")?;
    let cipher = ChaCha20Poly1305::new(
        (&key(
            x25519_dalek::StaticSecret::from(private)
                .diffie_hellman(&x25519_dalek::PublicKey::from(ephemeral)),
            b"tunnel-answer",
        )?)
            .into(),
    );
    serde_json::from_slice(
        &cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| "failed to decrypt tunnel answer")?,
    )
    .map_err(|_| "invalid tunnel answer")
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct WireguardStats {
    pub tunnel_id: i32,
    pub peer_endpoint: Option<std::net::SocketAddr>,
    pub local_bridge: bool,
    pub last_handshake_ms: Option<i64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

pub const WIREGUARD_STATS_BATCH: usize = 128;

pub const OPENVPN_LISTENER_PORT_LIMIT: usize = 32;
pub const OPENVPN_STUN_CANDIDATE_LIMIT: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct OpenvpnTcpCandidate {
    pub local_port: u16,
    pub endpoint: std::net::SocketAddr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct OpenvpnTcpFailure {
    pub tunnel_id: i32,
    pub endpoint: std::net::SocketAddr,
}

/// STUN observations are Internet endpoints, unlike explicitly configured LAN addresses.
pub fn valid_openvpn_stun_ip(ip: std::net::IpAddr, ipv6: bool) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) if !ipv6 => {
            let [a, b, c, _] = ip.octets();
            !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_documentation()
                || a == 0 || a >= 224 || (a == 100 && (64..=127).contains(&b))
                || (a == 192 && b == 0 && c == 0) || (a == 192 && b == 88 && c == 99)
                || (a == 198 && (b == 18 || b == 19)))
        }
        std::net::IpAddr::V6(ip) if ipv6 => {
            let [a, b, c, ..] = ip.segments();
            // Limit discovery to global unicast, excluding documentation, transition and special-use blocks.
            a & 0xe000 == 0x2000 && a != 0x2002 && (a, b) != (0x2001, 0x0db8)
                && !(a == 0x2001 && b < 0x0200) && !(a == 0x3fff && b < 0x1000)
                && (a, b, c) != (0x2620, 0x004f, 0x8000)
        }
        _ => false,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct OpenvpnListenerPorts {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ipv4: Vec<u16>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ipv6: Vec<u16>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unavailable: Vec<u16>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tcp_ipv4: Vec<OpenvpnTcpCandidate>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tcp_ipv6: Vec<OpenvpnTcpCandidate>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub failed_tcp_endpoints: Vec<OpenvpnTcpFailure>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct ClientReport {
    // Keep the existing Features request shape for older controllers.
    #[serde(flatten)]
    pub features: FeatureSupport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub openvpn_listener_ports: Option<OpenvpnListenerPorts>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum ControlRequest {
    Enroll(EnrollmentRequest),
    Features(ClientReport),
    Snapshot,
    TunnelAnswerEnvelope(EncryptedEnvelope),
    WireguardStats(Vec<WireguardStats>),
}

/// Capabilities and release reported by the authenticated controller RPC peer.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct ControllerFeatures {
    // Preserve the Features response shape for older clients.
    #[serde(flatten)]
    pub features: FeatureSupport,
    #[serde(skip_serializing_if = "Option::is_none")]
    controller_version: Option<String>,
}

impl ControllerFeatures {
    pub fn new(features: FeatureSupport, controller_version: &str) -> Self {
        Self { features, controller_version: Some(controller_version.into()) }
    }

    pub fn controller_version(&self) -> Option<&str> {
        self.controller_version.as_deref().filter(|version| {
            !version.is_empty() && version.len() <= 128
                && version.bytes().all(|byte| byte.is_ascii_alphanumeric() || b".+-".contains(&byte))
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum ControlResponse {
    Enrolled(EnrollmentResponse),
    Features(ControllerFeatures),
    SnapshotEnvelope(EncryptedEnvelope),
    Accepted,
    Rejected(String),
}

pub fn accept_revision(current: i64, received: i64) -> Result<bool, &'static str> {
    if received < 0 {
        return Err("invalid topology revision");
    }
    Ok(received > current)
}

#[cfg(test)]
#[path = "control_test.rs"]
mod tests;
