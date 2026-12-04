use chrono;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeshTopology {
    #[default]
    Full,
    Bipartite,
}

impl MeshTopology {
    pub fn is_full(&self) -> bool { *self == Self::Full }
    pub fn as_str(self) -> &'static str {
        match self { Self::Full => "full", Self::Bipartite => "bipartite" }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeshGroup { A, B }

impl MeshGroup {
    pub fn as_str(self) -> &'static str { match self { Self::A => "a", Self::B => "b" } }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct CreateInvitePayload {
    pub expires_at: Option<i64>,
    pub max_uses: Option<i32>,
    pub join_mesh: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<MeshGroup>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct CreateInviteResponse {
    pub success: bool,
    pub invite_code: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Invite {
    pub id: i32,
    pub code: String,
    pub created_at: chrono::NaiveDateTime,
    pub expires_at: Option<chrono::NaiveDateTime>,
    pub used_count: i32,
    pub override_join_mesh: Option<i32>,
    pub max_uses: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct GetInvitesResponse {
    pub success: bool,
    pub invites: Vec<Invite>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct CreateMeshPayload {
    pub name: String,
    pub auto_wireguard: Option<bool>,
    pub auto_wireguard_mtu: Option<i32>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct CreateMeshResponse {
    pub success: bool,
    pub mesh_group_id: i32,
}
