use diesel::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Queryable, Selectable, Clone)]
#[diesel(table_name = crate::schema::nodes)]
#[diesel(check_for_backend(diesel::sqlite::Sqlite))]
pub struct Node {
    pub id: i32,
    pub name: String,
    pub auth_key: String,
    pub created_at: chrono::NaiveDateTime,
    pub last_seen: Option<chrono::NaiveDateTime>,
}

#[derive(Insertable)]
#[diesel(table_name = crate::schema::nodes)]
pub struct NewNode<'a> {
    pub name: &'a str,
    pub auth_key: &'a str,
}

#[derive(Queryable, Selectable, Clone)]
#[diesel(table_name = crate::schema::node_control_identities)]
#[diesel(check_for_backend(diesel::sqlite::Sqlite))]
pub struct NodeControlIdentity {
    pub node_id: i32,
    pub peer_id: String,
    pub signing_key: String,
    pub encryption_key: String,
    pub topology_revision: i64,
    pub created_at: chrono::NaiveDateTime,
    pub updated_at: chrono::NaiveDateTime,
}

#[derive(Insertable)]
#[diesel(table_name = crate::schema::node_control_identities)]
pub struct NewNodeControlIdentity<'a> {
    pub node_id: i32,
    pub peer_id: &'a str,
    pub signing_key: &'a str,
    pub encryption_key: &'a str,
}

#[derive(Queryable, Selectable, Clone)]
#[diesel(table_name = crate::schema::wireguard_tunnels)]
#[diesel(check_for_backend(diesel::sqlite::Sqlite))]
pub struct WireguardTunnel {
    pub id: i32,
    pub node_id_peer1: i32,
    pub node_id_peer2: i32,
    pub endpoint_peer1: Option<String>,
    pub endpoint_peer2: Option<String>,
    pub peer1_answered: i16,
    pub peer2_answered: i16,
    pub mtu: i32,
    pub endpoint_ipv6: bool,
    pub fec: bool,
    pub faketcp: bool,
    pub created_at: chrono::NaiveDateTime,
    pub updated_at: chrono::NaiveDateTime,
}

#[derive(Insertable)]
#[diesel(table_name = crate::schema::wireguard_tunnels)]
pub struct NewWireguardTunnel {
    pub node_id_peer1: i32,
    pub node_id_peer2: i32,
    pub endpoint_peer1: Option<String>,
    pub endpoint_peer2: Option<String>,
    pub mtu: i32,
    pub endpoint_ipv6: bool,
}

#[derive(Queryable, Selectable, Clone, Serialize, Deserialize)]
#[diesel(table_name = crate::schema::invites)]
#[diesel(check_for_backend(diesel::sqlite::Sqlite))]
pub struct Invite {
    pub id: i32,
    pub code: String,
    pub created_at: chrono::NaiveDateTime,
    pub expires_at: Option<chrono::NaiveDateTime>,
    pub used_count: i32,
    pub override_join_mesh: Option<i32>,
    pub max_uses: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mesh_group: Option<String>,
}

#[derive(Insertable)]
#[diesel(table_name = crate::schema::invites)]
pub struct NewInvite<'a> {
    pub code: &'a str,
    pub expires_at: Option<chrono::NaiveDateTime>,
    pub max_uses: Option<i32>,
    pub override_join_mesh: Option<i32>,
}

#[derive(Queryable, Selectable, Clone)]
#[diesel(table_name = crate::schema::mesh_groups)]
#[diesel(check_for_backend(diesel::sqlite::Sqlite))]
pub struct MeshGroup {
    pub id: i32,
    pub name: String,
    pub auto_wireguard: bool,
    pub auto_wireguard_mtu: i32,
    pub created_at: chrono::NaiveDateTime,
    pub auto_wireguard_fec: bool,
    pub auto_wireguard_faketcp: bool,
    pub wireguard_family: String,
    pub topology: String,
}

impl MeshGroup {
    pub(crate) fn endpoint_families(&self) -> &'static [bool] {
        if !self.auto_wireguard { return &[]; }
        match self.wireguard_family.as_str() {
            "ipv4" => &[false],
            "ipv6" => &[true],
            "both" => &[false, true],
            _ => unreachable!("mesh family constrained by schema"),
        }
    }
}

#[derive(Insertable)]
#[diesel(table_name = crate::schema::mesh_groups)]
pub struct NewMeshGroup<'a> {
    pub name: &'a str,
    pub auto_wireguard: bool,
    pub auto_wireguard_mtu: i32,
}

#[derive(Queryable, Selectable, Clone)]
#[diesel(table_name = crate::schema::mesh_group_memberships)]
#[diesel(check_for_backend(diesel::sqlite::Sqlite))]
pub struct MeshGroupMembership {
    pub id: i32,
    pub mesh_group_id: i32,
    pub node_id: i32,
    pub created_at: chrono::NaiveDateTime,
    pub mesh_group: Option<String>,
}

#[derive(Insertable)]
#[diesel(table_name = crate::schema::mesh_group_memberships)]
pub struct NewMeshGroupMembership {
    pub mesh_group_id: i32,
    pub node_id: i32,
}

#[derive(Queryable, Selectable, Clone)]
#[diesel(table_name = crate::schema::settings)]
#[diesel(check_for_backend(diesel::sqlite::Sqlite))]
pub struct Setting {
    pub id: i32,
    pub key: String,
    pub value: String,
    pub created_at: chrono::NaiveDateTime,
    pub updated_at: chrono::NaiveDateTime,
}

#[derive(Insertable)]
#[diesel(table_name = crate::schema::settings)]
pub struct NewSetting<'a> {
    pub key: &'a str,
    pub value: &'a str,
}
