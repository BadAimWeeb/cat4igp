use cat4igp_shared::custom_type::WireguardAnswered;
use crate::{
    models::{Invite, Node},
};
use diesel::prelude::*;
use diesel_migrations::{EmbeddedMigrations, MigrationHarness, embed_migrations};
use std::{env, time::{Duration, Instant}};
use uuid::Uuid;

const MIGRATIONS: EmbeddedMigrations = embed_migrations!("migrations");

fn check_schema(conn: &mut SqliteConnection, allow_pending: bool) -> Result<(), String> {
    use diesel::migration::MigrationSource;
    let expected =
        <EmbeddedMigrations as MigrationSource<diesel::sqlite::Sqlite>>::migrations(&MIGRATIONS)
            .map_err(|_| "cannot read embedded schema")?
            .into_iter()
            .map(|m| m.name().version().as_owned())
            .collect::<std::collections::BTreeSet<_>>();
    let actual = conn
        .applied_migrations()
        .map_err(|_| "cannot read backup schema")?
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>();
    if !actual.is_subset(&expected) || (!allow_pending && actual != expected) {
        return Err("backup schema differs from this binary; coordinated upgrade required".into());
    }
    Ok(())
}

pub(crate) fn verify_schema(conn: &mut SqliteConnection) -> Result<(), String> {
    check_schema(conn, false)
}

/// Inspect legacy consensus tables before SQLite is configured or migrations run.
/// Empty tables are part of the historical standalone schema; any stored state is
/// rejected because this binary has no safe way to recover or apply it.
pub(crate) fn preflight_raft_database(path: &str) -> Result<(), String> {
    if path.is_empty() || path.starts_with("file:") || path.starts_with("sqlite:") {
        return Err("raft database preflight requires a filesystem path".into());
    }
    let path = match std::fs::canonicalize(path) {
        Ok(path) => path,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err("raft database preflight failed".into()),
    };
    use std::os::unix::ffi::OsStrExt;
    let encoded = path
        .as_os_str()
        .as_bytes()
        .iter()
        .map(|byte| format!("%{byte:02X}"))
        .collect::<String>();
    let mut conn = SqliteConnection::establish(&format!("file:{encoded}?mode=ro"))
        .map_err(|_| "raft database preflight failed".to_string())?;
    #[derive(diesel::QueryableByName)]
    struct Table {
        #[diesel(sql_type = diesel::sql_types::Text)]
        name: String,
    }
    #[derive(diesel::QueryableByName)]
    struct Count {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        count: i64,
    }
    let tables = diesel::sql_query(
        "SELECT name FROM sqlite_schema WHERE name IN ('raft_meta', 'raft_logs') ORDER BY name",
    )
    .load::<Table>(&mut conn)
    .map_err(|_| "raft database preflight failed".to_string())?;
    if tables.is_empty() {
        return Ok(());
    }
    if tables.len() != 2 {
        return Err("cluster compatibility preflight rejected incomplete consensus metadata".into());
    }
    let count = diesel::sql_query(
        "SELECT (SELECT count(*) FROM raft_meta) + (SELECT count(*) FROM raft_logs) AS count",
    )
    .get_result::<Count>(&mut conn)
    .map_err(|_| "raft database preflight failed".to_string())?;
    if count.count != 0 {
        return Err("cluster compatibility preflight rejected raft database; existing consensus state would be lost".into());
    }
    Ok(())
}

#[cfg(test)]
#[path = "db_test.rs"]
mod migration_tests;

pub fn migrate(conn: &mut SqliteConnection, apply: bool) -> Result<(), String> {
    if !apply {
        if conn
            .has_pending_migration(MIGRATIONS)
            .map_err(|e| e.to_string())?
        {
            return Err("pending database migrations; run cat4igp-server migrate".into());
        }
        return verify_schema(conn);
    }
    // Serialize schema checks and commit the entire upgrade together. Diesel's
    // per-migration transactions become savepoints inside this transaction.
    let applied = conn
        .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|conn| {
            check_schema(conn, true)?;
            Ok(conn.run_pending_migrations(MIGRATIONS)?.len())
        })
        .map_err(|e| e.to_string())?;
    eprintln!(
        "Database is up to date ({} migrations applied)",
        applied
    );
    Ok(())
}

pub fn establish_connection() -> SqliteConnection {
    let database_url = env::var("DATABASE_URL").expect("DATABASE_URL must be set");
    let mut conn = SqliteConnection::establish(&database_url)
        .unwrap_or_else(|_| panic!("Error connecting to {}", database_url));
    configure_connection(&mut conn).expect("cannot configure SQLite durability");
    conn
}

pub fn configure_connection(conn: &mut SqliteConnection) -> Result<(), diesel::result::Error> {
    use diesel::connection::SimpleConnection;
    conn.batch_execute(
        "PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;",
    )
}

pub fn authenticate(conn: &mut SqliteConnection, key: &str) -> Result<Node, diesel::result::Error> {
    use crate::schema::nodes::dsl::*;

    nodes
        .filter(auth_key.eq(key))
        .select(Node::as_select())
        .first(conn)
}

pub(crate) fn identity_revoked(
    conn: &mut SqliteConnection,
    peer: &str,
) -> Result<bool, diesel::result::Error> {
    #[derive(QueryableByName)]
    struct Count {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        n: i64,
    }
    Ok(
        diesel::sql_query("SELECT COUNT(*) AS n FROM application_kv WHERE key=?")
            .bind::<diesel::sql_types::Text, _>(format!("node_revocation/{peer}"))
            .get_result::<Count>(conn)?
            .n
            != 0,
    )
}

pub(crate) fn next_management_id(
    conn: &mut SqliteConnection,
    kind: &str,
) -> Result<i32, diesel::result::Error> {
    #[derive(QueryableByName)]
    struct Id {
        #[diesel(sql_type = diesel::sql_types::Integer)]
        id: i32,
    }
    diesel::sql_query(
        "SELECT CAST(value AS INTEGER)+1 AS id FROM application_kv WHERE key=? AND CASE WHEN json_valid(value) THEN json_type(value)='integer' AND CAST(value AS INTEGER) BETWEEN 0 AND 2147483646 ELSE 0 END",
    )
    .bind::<diesel::sql_types::Text, _>(format!("management_id/{kind}"))
    .get_result::<Id>(conn)
    .map(|r| r.id)
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct InviteCommand {
    pub request_id: String,
    pub id: i32,
    pub code: String,
    pub expires_at: Option<chrono::NaiveDateTime>,
    pub max_uses: Option<i32>,
    pub join_mesh: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<cat4igp_shared::rest::operator::MeshGroup>,
    pub applied_at: chrono::NaiveDateTime,
}

pub fn apply_invite(
    conn: &mut SqliteConnection,
    command: &InviteCommand,
) -> Result<Result<String, String>, diesel::result::Error> {
    use diesel::sql_types::Text;
    #[derive(QueryableByName)]
    struct Previous {
        #[diesel(sql_type = Text)]
        fingerprint: String,
        #[diesel(sql_type = Text)]
        result: String,
    }
    if command.request_id.is_empty() || command.request_id.len() > 128 {
        return Ok(Err("request ID must contain 1..128 bytes".into()));
    }
    if command.id <= 0 || command.code.is_empty() || command.code.len() > 128 {
        return Ok(Err("invalid selected invite ID/code".into()));
    }
    // One authenticated operator principal today; scope by operator ID when multi-operator auth exists.
    let fingerprint = if let Some(group) = command.group {
        serde_json::to_string(&(command.expires_at, command.max_uses, command.join_mesh, group)).unwrap()
    } else {
        serde_json::to_string(&(command.expires_at, command.max_uses, command.join_mesh)).unwrap()
    };
    conn.transaction(|conn| {
        if let Some(previous) = diesel::sql_query("SELECT json_extract(value,'$.fingerprint') AS fingerprint, json_extract(value,'$.result') AS result FROM application_kv WHERE key = ?")
            .bind::<Text, _>(format!("operator_invite_result/{}", command.request_id)).get_result::<Previous>(conn).optional()? {
            return Ok(if previous.fingerprint == fingerprint {
                serde_json::from_str(&previous.result).map_err(|e| diesel::result::Error::DeserializationError(Box::new(e)))?
            } else { Err("request ID reused with different invite settings".into()) });
        }
        let result = if command.max_uses.is_some_and(|n| n <= 0)
            || command.expires_at.is_some_and(|t| t <= command.applied_at) {
            Err("invite capacity must be positive and expiry must be in the future".into())
        } else if let Some(mesh) = command.join_mesh {
            use crate::schema::mesh_groups::dsl::*;
            match mesh_groups.find(mesh).select(topology).first::<String>(conn).optional()? {
                None => Err("unknown invite mesh".into()),
                Some(t) if !valid_mesh_group(&t, command.group.map(|group| group.as_str())) => Err(mesh_group_error(&t).into()),
                Some(_) => Ok(command.code.clone()),
            }
        } else if command.group.is_some() {
            Err("mesh group requires an invite mesh".into())
        } else { Ok(command.code.clone()) };
        if result.is_ok() {
            use crate::schema::invites::dsl::*;
            diesel::insert_into(invites).values((id.eq(command.id), code.eq(&command.code),
                created_at.eq(command.applied_at), expires_at.eq(command.expires_at), used_count.eq(0),
                max_uses.eq(command.max_uses), override_join_mesh.eq(command.join_mesh),
                mesh_group.eq(command.group.map(|group| group.as_str())))).execute(conn)?;
        }
        // ponytail: lifetime retries retain one row/request; prune only with an explicit retry-window contract.
        diesel::sql_query("INSERT INTO application_kv (key, value) VALUES (?, json_object('fingerprint', ?, 'result', ?))")
            .bind::<Text, _>(format!("operator_invite_result/{}", command.request_id)).bind::<Text, _>(&fingerprint)
            .bind::<Text, _>(serde_json::to_string(&result).unwrap()).execute(conn)?;
        Ok(result)
    })
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct InitializeCommand {
    pub signing_private_key: String,
    pub encryption_private_key: String,
    pub network_id: String,
    pub applied_at: chrono::NaiveDateTime,
}

pub fn apply_initialization(
    conn: &mut SqliteConnection,
    command: &InitializeCommand,
) -> Result<(), diesel::result::Error> {
    use crate::schema::settings::dsl::*;
    let valid = command.signing_private_key.len() <= 1024
        && crate::hex_decode(&command.signing_private_key)
            .ok()
            .is_some_and(|bytes| libp2p::identity::Keypair::from_protobuf_encoding(&bytes).is_ok())
        && command.encryption_private_key.len() == 64
        && crate::hex_decode(&command.encryption_private_key).is_ok()
        && !command.network_id.is_empty()
        && command.network_id.len() <= 128;
    if !valid {
        return Err(diesel::result::Error::RollbackTransaction);
    }
    // Import preserves existing identities, including partially initialized legacy databases.
    conn.transaction(|conn| {
        for (name, value_) in [
            ("control_private_key", &command.signing_private_key),
            (
                "control_encryption_private_key",
                &command.encryption_private_key,
            ),
            ("control_network_id", &command.network_id),
        ] {
            diesel::insert_into(settings)
                .values((
                    key.eq(name),
                    value.eq(value_),
                    created_at.eq(command.applied_at),
                    updated_at.eq(command.applied_at),
                ))
                .on_conflict(key)
                .do_nothing()
                .execute(conn)?;
        }
        Ok(())
    })
}

pub fn register_node(
    conn: &mut SqliteConnection,
    node_name: &str,
    invitation_key: &str,
) -> Result<(i32, String, Option<i32>), diesel::result::Error> {
    use crate::schema::invites::dsl::*;
    use crate::schema::nodes;

    let inv = invites
        .filter(code.eq(invitation_key))
        .first::<Invite>(conn)?;

    if inv
        .expires_at
        .is_some_and(|expires| expires < chrono::Utc::now().naive_utc())
    {
        return Err(diesel::result::Error::NotFound);
    }

    if let Some(max) = inv.max_uses {
        if inv.used_count >= max {
            return Err(diesel::result::Error::NotFound);
        }
    }

    diesel::update(invites.filter(id.eq(inv.id)))
        .set(used_count.eq(used_count + 1))
        .execute(conn)?;

    let nauthk = Uuid::new_v4().to_string();

    let new_node = crate::models::NewNode {
        name: node_name,
        auth_key: &nauthk,
    };

    let node = diesel::insert_into(nodes::table)
        .values((&new_node, nodes::id.eq(next_management_id(conn, "node")?)))
        .get_result::<crate::models::Node>(conn)?;

    Ok((node.id, nauthk, inv.override_join_mesh))
}

pub fn register_control_identity(
    conn: &mut SqliteConnection,
    node_id_val: i32,
    peer_id_val: &str,
    signing_key_val: &str,
    encryption_key_val: &str,
) -> Result<(), diesel::result::Error> {
    use crate::schema::node_control_identities;

    diesel::insert_into(node_control_identities::table)
        .values(&crate::models::NewNodeControlIdentity {
            node_id: node_id_val,
            peer_id: peer_id_val,
            signing_key: signing_key_val,
            encryption_key: encryption_key_val,
        })
        .execute(conn)?;
    Ok(())
}

pub fn control_identity_for_peer(
    conn: &mut SqliteConnection,
    peer_id_val: &str,
) -> Result<crate::models::NodeControlIdentity, diesel::result::Error> {
    use crate::schema::node_control_identities::dsl::*;

    if identity_revoked(conn, peer_id_val)? {
        return Err(diesel::result::Error::NotFound);
    }
    node_control_identities
        .filter(peer_id.eq(peer_id_val))
        .select(crate::models::NodeControlIdentity::as_select())
        .first(conn)
}

pub fn control_identity_for_node(
    conn: &mut SqliteConnection,
    node_id_val: i32,
) -> Result<crate::models::NodeControlIdentity, diesel::result::Error> {
    use crate::schema::node_control_identities::dsl::*;

    node_control_identities
        .filter(node_id.eq(node_id_val))
        .select(crate::models::NodeControlIdentity::as_select())
        .first(conn)
}

pub fn bump_control_revision(
    conn: &mut SqliteConnection,
    node_id_val: i32,
) -> Result<i64, diesel::result::Error> {
    bump_control_revision_at(conn, node_id_val, chrono::Utc::now().naive_utc())
}

pub(crate) fn bump_control_revision_at(
    conn: &mut SqliteConnection,
    node_id_val: i32,
    applied_at: chrono::NaiveDateTime,
) -> Result<i64, diesel::result::Error> {
    use crate::schema::node_control_identities::dsl::*;

    diesel::update(node_control_identities.filter(node_id.eq(node_id_val)))
        .set((
            topology_revision.eq(topology_revision + 1),
            updated_at.eq(applied_at),
        ))
        .execute(conn)?;
    node_control_identities
        .filter(node_id.eq(node_id_val))
        .select(topology_revision)
        .first(conn)
}

pub fn get_invites(
    conn: &mut SqliteConnection,
) -> Result<Vec<crate::models::Invite>, diesel::result::Error> {
    use crate::schema::invites::dsl::*;

    let results = invites
        .select(crate::models::Invite::as_select())
        .load::<crate::models::Invite>(conn)?;

    Ok(results)
}

pub fn update_node_name(
    conn: &mut SqliteConnection,
    node_id_val: i32,
    new_name: &str,
) -> Result<(), diesel::result::Error> {
    use crate::schema::nodes::dsl::*;

    diesel::update(nodes.filter(id.eq(node_id_val)))
        .set(name.eq(new_name))
        .execute(conn)?;

    Ok(())
}

pub fn get_server_side_node_info(
    conn: &mut SqliteConnection,
    node_id_val: i32,
) -> Result<(String, chrono::NaiveDateTime), diesel::result::Error> {
    use crate::schema::nodes::dsl::*;

    nodes
        .filter(id.eq(node_id_val))
        .select((name, created_at))
        .first::<(String, chrono::NaiveDateTime)>(conn)
}

pub fn get_node_list(
    conn: &mut SqliteConnection,
) -> Result<Vec<crate::models::Node>, diesel::result::Error> {
    use crate::schema::nodes::dsl::*;

    nodes
        .select(crate::models::Node::as_select())
        .load::<crate::models::Node>(conn)
}

pub fn get_wireguard_pubkey(
    conn: &mut SqliteConnection,
    node_id_val: i32,
) -> Result<String, diesel::result::Error> {
    #[derive(QueryableByName)]
    struct Key { #[diesel(sql_type = diesel::sql_types::Text)] public_key: String }
    diesel::sql_query("SELECT json_extract(value,'$.public_key') AS public_key FROM application_kv WHERE key=?")
        .bind::<diesel::sql_types::Text, _>(format!("wireguard_key/{node_id_val}"))
        .get_result::<Key>(conn).map(|key| key.public_key)
}

pub(crate) fn record_wireguard_stats(conn: &mut SqliteConnection, node: i32, samples: &[cat4igp_shared::control::WireguardStats]) -> QueryResult<()> {
    use diesel::sql_types::{Integer, Text};
    let reported_at_ms = chrono::Utc::now().timestamp_millis();
    conn.transaction(|conn| {
        for sample in samples {
            let value = serde_json::json!({
                "peer_endpoint": sample.peer_endpoint.map(|addr| addr.to_string()),
                "local_bridge": sample.local_bridge,
                "last_handshake_ms": sample.last_handshake_ms.filter(|time| *time > 0),
                "rx_bytes": sample.rx_bytes.to_string(), "tx_bytes": sample.tx_bytes.to_string(),
                "reported_at_ms": reported_at_ms,
            }).to_string();
            diesel::sql_query("INSERT INTO application_kv(key,value) SELECT 'wireguard_stats/' || id || '/' || ?2, ?3 \
                FROM wireguard_tunnels WHERE id=?1 AND (node_id_peer1=?2 OR node_id_peer2=?2) \
                ON CONFLICT(key) DO UPDATE SET value=excluded.value")
                .bind::<Integer,_>(sample.tunnel_id).bind::<Integer,_>(node).bind::<Text,_>(value).execute(conn)?;
        }
        Ok(())
    })
}

pub fn create_wireguard_tunnel(
    conn: &mut SqliteConnection,
    peer1_id: i32,
    peer2_id: i32,
    mtu_val: i32,
    endpoint_should_be_ipv6: bool,
) -> Result<(), diesel::result::Error> {
    create_manual_wireguard_at(conn, peer1_id, peer2_id, mtu_val, endpoint_should_be_ipv6, false, chrono::Utc::now().naive_utc())
}

pub(crate) fn create_manual_wireguard_at(conn: &mut SqliteConnection, peer1_id: i32, peer2_id: i32,
    mtu_val: i32, endpoint_should_be_ipv6: bool, force_duplicate: bool, at: chrono::NaiveDateTime) -> QueryResult<()> {
    let existing = if force_duplicate { None } else {
        shareable_wireguard(conn, peer1_id, peer2_id, mtu_val, endpoint_should_be_ipv6, false)?
    };
    let id = match existing {
        Some(id) => id,
        None => insert_wireguard_tunnel(conn, peer1_id, peer2_id, mtu_val, endpoint_should_be_ipv6, at)?,
    };
    crate::wireguard_ipv4::ensure(conn, id)?;
    attach_wireguard_intent(conn, id, "manual", 0)?;
    Ok(())
}

pub(crate) fn mesh_tunnel_sharing(conn: &mut SqliteConnection, mesh: i32) -> QueryResult<bool> {
    use crate::schema::application_kv::dsl::*;
    Ok(application_kv.find(format!("mesh_dedicated_wireguard/{mesh}")).select(key).first::<String>(conn).optional()?.is_none())
}

pub(crate) fn set_mesh_tunnel_sharing(conn: &mut SqliteConnection, mesh: i32, share: bool) -> QueryResult<()> {
    use crate::schema::application_kv::dsl::*;
    let marker = format!("mesh_dedicated_wireguard/{mesh}");
    if share {
        diesel::delete(application_kv.find(marker)).execute(conn)?;
    } else {
        diesel::insert_into(application_kv).values((key.eq(marker), value.eq("true"))).execute(conn)?;
    }
    Ok(())
}

fn attach_wireguard_intent(conn: &mut SqliteConnection, id: i32, kind: &str, mesh: i32) -> QueryResult<()> {
    use diesel::sql_types::{Integer, Text};
    diesel::sql_query("INSERT OR IGNORE INTO tunnel_intents(tunnel_id,kind,mesh_id) VALUES (?,?,?)")
        .bind::<Integer,_>(id).bind::<Text,_>(kind).bind::<Integer,_>(mesh).execute(conn)?;
    Ok(())
}

// Timings exclude the separately measured IPv4 pool load and allocations.
#[derive(Debug, Default)]
pub(crate) struct WireguardMoveProfile {
    pub(crate) scanned: usize,
    pub(crate) lookups: usize,
    pub(crate) created: usize,
    pub(crate) reused: usize,
    pub(crate) moved: usize,
    pub(crate) address_pool_loads: usize,
    pub(crate) address_allocations: usize,
    pub(crate) scan_time: Duration,
    pub(crate) lookup_time: Duration,
    pub(crate) create_time: Duration,
    pub(crate) reuse_time: Duration,
    pub(crate) move_time: Duration,
    pub(crate) address_pool_load_time: Duration,
    pub(crate) address_allocate_time: Duration,
}

#[derive(Default)]
struct WireguardMove {
    // The writer transaction owns all link changes until the move and any family additions are done.
    pool: Option<crate::wireguard_ipv4::LinkPool>,
    profile: WireguardMoveProfile,
}

impl WireguardMove {
    fn lookup(&mut self, conn: &mut SqliteConnection, mesh: &crate::models::MeshGroup, (a, b): (i32, i32), ipv6: bool) -> QueryResult<Option<i32>> {
        let start = Instant::now();
        let id = shareable_wireguard(conn, a, b, mesh.auto_wireguard_mtu, ipv6, mesh.auto_wireguard_faketcp)?;
        self.profile.lookup_time += start.elapsed();
        self.profile.lookups += 1;
        Ok(id)
    }

    fn replacement(&mut self, conn: &mut SqliteConnection, mesh: &crate::models::MeshGroup,
        (a, b): (i32, i32), ipv6: bool, at: chrono::NaiveDateTime, existing: Option<i32>) -> QueryResult<i32> {
        let start = Instant::now();
        let id = match existing {
            Some(id) => id,
            None => insert_wireguard_tunnel(conn, a, b, mesh.auto_wireguard_mtu, ipv6, at)?,
        };
        let needs_pair = crate::wireguard_ipv4::load(conn, id)?.is_none();
        if existing.is_some() {
            self.profile.reused += 1;
            self.profile.reuse_time += start.elapsed();
        } else {
            self.profile.created += 1;
            self.profile.create_time += start.elapsed();
        }
        if needs_pair {
            let pool = match &mut self.pool {
                Some(pool) => pool,
                slot => {
                    let start = Instant::now();
                    let pool = slot.insert(crate::wireguard_ipv4::LinkPool::load(conn)?);
                    self.profile.address_pool_loads += 1;
                    self.profile.address_pool_load_time += start.elapsed();
                    pool
                }
            };
            let start = Instant::now();
            pool.allocate_wireguard(conn, id)?;
            self.profile.address_allocations += 1;
            self.profile.address_allocate_time += start.elapsed();
        }
        Ok(id)
    }
}

pub(crate) fn move_mesh_wireguard(
    conn: &mut SqliteConnection,
    mesh: &crate::models::MeshGroup,
    new_sharing: Option<bool>,
    at: chrono::NaiveDateTime,
) -> QueryResult<WireguardMoveProfile> {
    let mut movement = WireguardMove::default();
    move_wireguard_intents(conn, mesh, new_sharing, at, &mut movement)?;
    Ok(movement.profile)
}

fn move_wireguard_intents(
    conn: &mut SqliteConnection,
    mesh: &crate::models::MeshGroup,
    new_sharing: Option<bool>,
    at: chrono::NaiveDateTime,
    movement: &mut WireguardMove,
) -> QueryResult<()> {
    use crate::schema::{application_kv as kv, wireguard_tunnels as wg, tunnel_intents as ti};
    let start = Instant::now();
    let was_sharing = mesh_tunnel_sharing(conn, mesh.id)?;
    if new_sharing == Some(was_sharing) {
        movement.profile.scan_time += start.elapsed();
        return Ok(());
    }
    let share = new_sharing.unwrap_or(was_sharing);
    let mtu = mesh.auto_wireguard_mtu;
    let mut links = wg::table.inner_join(ti::table.on(ti::tunnel_id.eq(wg::id)))
        .filter(ti::kind.eq("mesh")).filter(ti::mesh_id.eq(mesh.id))
        .select((wg::id, wg::node_id_peer1, wg::node_id_peer2, wg::endpoint_ipv6, wg::mtu))
        .order(wg::id).into_boxed();
    if new_sharing.is_none() {
        links = links.filter(wg::mtu.ne(mtu));
    }
    let links = links.load::<(i32, i32, i32, bool, i32)>(conn)?;
    movement.profile.scan_time += start.elapsed();
    movement.profile.scanned += links.len();
    for (old, a, b, ipv6, old_mtu) in links {
        // Keep the dedicated marker until after selection so an old link cannot hide a shareable match.
        let existing = if share {
            movement.lookup(conn, mesh, (a, b), ipv6)?
        } else { None };
        if existing.is_none() && share && old_mtu == mtu {
            let start = Instant::now();
            let compatible = !mesh.auto_wireguard_faketcp ||
                crate::refresh::load(conn, old)?.mode != cat4igp_shared::control::RefreshMode::Proxy;
            movement.profile.lookup_time += start.elapsed();
            if compatible { continue; }
        }
        let replacement = movement.replacement(conn, mesh, (a, b), ipv6, at, existing)?;
        let start = Instant::now();
        attach_wireguard_intent(conn, replacement, "mesh", mesh.id)?;
        // A move knows the exact canonical key and need not scan the JSON intent view.
        diesel::delete(kv::table.find(format!("tunnel_intent/{old}/mesh/{}", mesh.id))).execute(conn)?;
        movement.profile.moved += 1;
        movement.profile.move_time += start.elapsed();
    }
    if let Some(share) = new_sharing {
        set_mesh_tunnel_sharing(conn, mesh.id, share)?;
    }
    Ok(())
}

/// Apply family changes without touching links for unchanged families.
pub(crate) fn change_mesh_wireguard_families(
    conn: &mut SqliteConnection,
    mesh: &crate::models::MeshGroup,
    previous: &[bool],
    sharing: Option<bool>,
    at: chrono::NaiveDateTime,
) -> QueryResult<WireguardMoveProfile> {
    use crate::schema::{mesh_group_memberships as mm, tunnel_intents as ti, wireguard_tunnels as wg};
    let families = mesh.endpoint_families();
    for &ipv6 in previous.iter().filter(|family| !families.contains(family)) {
        diesel::delete(ti::table.filter(ti::kind.eq("mesh")).filter(ti::mesh_id.eq(mesh.id))
            .filter(ti::tunnel_id.eq_any(wg::table.filter(wg::endpoint_ipv6.eq(ipv6)).select(wg::id))))
            .execute(conn)?;
    }
    let mut movement = WireguardMove::default();
    move_wireguard_intents(conn, mesh, sharing, at, &mut movement)?;
    if families.iter().all(|family| previous.contains(family)) { return Ok(movement.profile); }
    let members = mm::table.filter(mm::mesh_group_id.eq(mesh.id)).order(mm::node_id)
        .select((mm::node_id, mm::mesh_group)).load::<(i32, Option<String>)>(conn)?;
    let share = mesh_tunnel_sharing(conn, mesh.id)?;
    for (index, (a, group_a)) in members.iter().enumerate() {
        for (b, group_b) in &members[index + 1..] {
            if mesh.topology == "bipartite" && (group_a.is_none() || group_b.is_none() || group_a == group_b) {
                continue;
            }
            for &ipv6 in families.iter().filter(|family| !previous.contains(family)) {
                let existing = if share { movement.lookup(conn, mesh, (*a, *b), ipv6)? } else { None };
                let id = movement.replacement(conn, mesh, (*a, *b), ipv6, at, existing)?;
                attach_wireguard_intent(conn, id, "mesh", mesh.id)?;
            }
        }
    }
    Ok(movement.profile)
}

fn attach_mesh_wireguard(conn: &mut SqliteConnection, mesh: &crate::models::MeshGroup, share: bool,
    (a, b): (i32, i32), ipv6: bool, at: chrono::NaiveDateTime) -> QueryResult<()> {
    let mtu = mesh.auto_wireguard_mtu;
    let existing = if share { shareable_wireguard(conn, a, b, mtu, ipv6, mesh.auto_wireguard_faketcp)? } else { None };
    let id = match existing {
        Some(id) => id,
        None => insert_wireguard_tunnel(conn, a, b, mtu, ipv6, at)?,
    };
    crate::wireguard_ipv4::ensure(conn, id)?;
    attach_wireguard_intent(conn, id, "mesh", mesh.id)
}

fn shareable_wireguard(
    conn: &mut SqliteConnection,
    a: i32,
    b: i32,
    mtu: i32,
    ipv6: bool,
    faketcp: bool,
) -> QueryResult<Option<i32>> {
    use crate::schema::wireguard_tunnels as wg;
    use diesel::{dsl::sql, sql_types::Bool};
    let mut candidates = wg::table
        .filter(wg::node_id_peer1.eq(a).and(wg::node_id_peer2.eq(b))
            .or(wg::node_id_peer1.eq(b).and(wg::node_id_peer2.eq(a))))
        .filter(wg::endpoint_ipv6.eq(ipv6)).filter(wg::mtu.eq(mtu))
        // The canonical intent keys put this tunnel's mesh intents in one indexed range.
        .filter(sql::<Bool>("NOT EXISTS (SELECT 1 FROM application_kv AS intent
            JOIN application_kv AS dedicated ON dedicated.key='mesh_dedicated_wireguard/' || json_extract(intent.value,'$[2]')
            WHERE intent.key >= 'tunnel_intent/' || wireguard_tunnels.id || '/mesh/'
              AND intent.key <  'tunnel_intent/' || wireguard_tunnels.id || '/mesh0')"))
        .select(wg::id).order(wg::id).into_boxed();
    if faketcp {
        candidates = candidates.filter(sql::<Bool>("NOT EXISTS (SELECT 1 FROM application_kv \
            WHERE key='wireguard_refresh/' || wireguard_tunnels.id AND json_extract(value, '$.mode')='proxy')"));
    }
    candidates.first::<i32>(conn).optional()
}

fn insert_wireguard_tunnel(
    conn: &mut SqliteConnection,
    peer1_id: i32,
    peer2_id: i32,
    mtu_val: i32,
    endpoint_should_be_ipv6: bool,
    applied_at: chrono::NaiveDateTime,
) -> QueryResult<i32> {
    use crate::schema::wireguard_tunnels;

    let new_tunnel = crate::models::NewWireguardTunnel {
        node_id_peer1: peer1_id,
        node_id_peer2: peer2_id,
        endpoint_peer1: None,
        endpoint_peer2: None,
        mtu: mtu_val,
        endpoint_ipv6: endpoint_should_be_ipv6,
    };

    let id = next_management_id(conn, "tunnel")?;
    diesel::insert_into(wireguard_tunnels::table)
        .values((
            &new_tunnel,
            wireguard_tunnels::id.eq(id),
            wireguard_tunnels::created_at.eq(applied_at),
            wireguard_tunnels::updated_at.eq(applied_at),
        ))
        .execute(conn)?;
    Ok(id)
}

pub fn get_wireguard_answers(
    conn: &mut SqliteConnection,
    node_id_val: i32,
) -> Result<Vec<crate::models::WireguardTunnel>, diesel::result::Error> {
    use crate::schema::wireguard_tunnels::dsl::*;

    let results = wireguard_tunnels
        .filter((node_id_peer1.eq(node_id_val)).or(node_id_peer2.eq(node_id_val)))
        .order(id.asc())
        .select(crate::models::WireguardTunnel::as_select())
        .load::<crate::models::WireguardTunnel>(conn)?;

    Ok(results)
}

#[derive(Clone, serde::Serialize, diesel::QueryableByName)]
pub(crate) struct L2tpRow {
    #[diesel(sql_type = diesel::sql_types::Integer)] pub id: i32,
    #[diesel(sql_type = diesel::sql_types::Text)] pub construction: String,
    #[diesel(sql_type = diesel::sql_types::Integer)] pub node_id_peer1: i32,
    #[diesel(sql_type = diesel::sql_types::Integer)] pub node_id_peer2: i32,
    #[diesel(sql_type = diesel::sql_types::Text)] pub endpoint_peer1: String,
    #[diesel(sql_type = diesel::sql_types::Text)] pub endpoint_peer2: String,
    #[diesel(sql_type = diesel::sql_types::Integer)] pub udp_port_peer1: i32,
    #[diesel(sql_type = diesel::sql_types::Integer)] pub udp_port_peer2: i32,
    #[diesel(sql_type = diesel::sql_types::BigInt)] pub session_id_peer1: i64,
    #[diesel(sql_type = diesel::sql_types::BigInt)] pub session_id_peer2: i64,
    #[diesel(sql_type = diesel::sql_types::Text)] pub cookie_peer1: String,
    #[diesel(sql_type = diesel::sql_types::Text)] pub cookie_peer2: String,
    #[diesel(sql_type = diesel::sql_types::Text)] pub security_mode: String,
    #[diesel(sql_type = diesel::sql_types::Nullable<diesel::sql_types::Integer>)] pub wireguard_tunnel_id: Option<i32>,
    #[diesel(sql_type = diesel::sql_types::Integer)] pub mtu: i32,
}

pub(crate) fn l2tp_rows(conn: &mut SqliteConnection) -> Result<Vec<L2tpRow>, diesel::result::Error> {
    diesel::sql_query("SELECT l.* FROM l2tpv3_tunnels l JOIN application_kv k ON k.key='l2tp_active/' || l.id ORDER BY l.id").load(conn)
}

pub(crate) fn all_l2tp_rows(conn: &mut SqliteConnection) -> Result<Vec<L2tpRow>, diesel::result::Error> {
    diesel::sql_query("SELECT * FROM l2tpv3_tunnels ORDER BY id").load(conn)
}

#[derive(Clone, serde::Serialize, diesel::QueryableByName)]
pub(crate) struct L2tpV2Row {
    #[diesel(sql_type = diesel::sql_types::Integer)] pub id: i32,
    #[diesel(sql_type = diesel::sql_types::Integer)] pub node_id_peer1: i32,
    #[diesel(sql_type = diesel::sql_types::Integer)] pub node_id_peer2: i32,
    #[diesel(sql_type = diesel::sql_types::Text)] pub endpoint_peer1: String,
    #[diesel(sql_type = diesel::sql_types::Text)] pub endpoint_peer2: String,
    #[diesel(sql_type = diesel::sql_types::Integer)] pub udp_port_peer1: i32,
    #[diesel(sql_type = diesel::sql_types::Integer)] pub udp_port_peer2: i32,
    #[diesel(sql_type = diesel::sql_types::Text)] pub address_peer1: String,
    #[diesel(sql_type = diesel::sql_types::Text)] pub address_peer2: String,
    #[serde(skip_serializing)]
    #[diesel(sql_type = diesel::sql_types::Text)] pub secret: String,
    #[diesel(sql_type = diesel::sql_types::Integer)] pub mtu: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[diesel(sql_type = diesel::sql_types::Nullable<diesel::sql_types::Integer>)] pub wireguard_tunnel_id: Option<i32>,
}

pub(crate) fn l2tp_v2_rows(conn: &mut SqliteConnection) -> Result<Vec<L2tpV2Row>, diesel::result::Error> {
    diesel::sql_query("SELECT * FROM l2tpv2_tunnels ORDER BY id").load(conn)
}

/// Last report from the node's authenticated control identity; absence means unknown.
fn reported<T: serde::de::DeserializeOwned>(conn: &mut SqliteConnection, node: i32) -> QueryResult<Option<T>> {
    use crate::schema::application_kv::dsl::*;
    application_kv.find(format!("features/{node}")).select(value).first::<String>(conn).optional()?
        .map(|raw| serde_json::from_str(&raw).map_err(|e| diesel::result::Error::DeserializationError(Box::new(e)))).transpose()
}

pub(crate) fn feature_support(conn: &mut SqliteConnection, node: i32) -> QueryResult<Option<cat4igp_shared::control::FeatureSupport>> {
    reported(conn, node)
}

pub(crate) fn client_report(conn: &mut SqliteConnection, node: i32) -> QueryResult<Option<cat4igp_shared::control::ClientReport>> {
    reported(conn, node)
}

#[cfg(test)]
pub(crate) fn set_feature_support(conn: &mut SqliteConnection, node: i32, features: cat4igp_shared::control::FeatureSupport) -> QueryResult<()> {
    let mut report = client_report(conn, node)?.unwrap_or_default();
    report.features = features;
    save_client_report(conn, node, &report)
}

pub(crate) fn save_client_report(conn: &mut SqliteConnection, node: i32, report: &cat4igp_shared::control::ClientReport) -> QueryResult<()> {
    let value = serde_json::to_string(report).map_err(|e| diesel::result::Error::SerializationError(Box::new(e)))?;
    diesel::sql_query("INSERT INTO application_kv(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value WHERE application_kv.value<>excluded.value")
        .bind::<diesel::sql_types::Text, _>(format!("features/{node}"))
        .bind::<diesel::sql_types::Text, _>(value).execute(conn)?;
    Ok(())
}

/// Refuse positive answers until both authenticated peers support this tunnel.
fn validate_answer_features(
    conn: &mut SqliteConnection,
    node: i32,
    tunnel: &crate::models::WireguardTunnel,
    refresh: &crate::refresh::State,
) -> Result<(), String> {
    use crate::schema::{mesh_groups as mg, tunnel_intents as ti};
    use cat4igp_shared::control::{FeatureSupport, RefreshMode};
    use diesel::dsl::{exists, select};

    let owning_meshes = || {
        ti::table.inner_join(mg::table.on(ti::mesh_id.eq(mg::id)))
            .filter(ti::kind.eq("mesh"))
            .filter(ti::tunnel_id.eq(tunnel.id))
    };
    let (mesh_fec, mesh_faketcp): (bool, bool) = if tunnel.fec && tunnel.faketcp {
        (false, false)
    } else {
        select((
            exists(owning_meshes().filter(mg::auto_wireguard_fec.eq(true))),
            exists(owning_meshes().filter(mg::auto_wireguard_faketcp.eq(true))),
        ))
        .get_result(conn)
        .map_err(|e| e.to_string())?
    };
    let required = FeatureSupport {
        wireguard: true,
        fec: tunnel.fec || mesh_fec,
        faketcp: tunnel.faketcp || mesh_faketcp,
        refresh_proxy: refresh.mode == RefreshMode::Proxy,
        refresh_dual_link: refresh.mode == RefreshMode::DualLink
            || crate::refresh::snapshot(refresh, true).active_generation != 0,
        ..Default::default()
    };
    let peer = if node == tunnel.node_id_peer1 { tunnel.node_id_peer2 } else { tunnel.node_id_peer1 };
    for peer in [node, peer] {
        match feature_support(conn, peer).map_err(|e| e.to_string())? {
            None => return Err(format!("node {peer} feature support unknown")),
            Some(features) if !features.supports(required) => return Err(format!("node {peer} lacks required feature")),
            _ => (),
        }
    }
    Ok(())
}

/// The transport-independent desired WireGuard state for one node.
pub fn topology_snapshot(
    conn: &mut SqliteConnection,
    node_id_val: i32,
    revision: i64,
) -> Result<cat4igp_shared::control::TopologySnapshot, diesel::result::Error> {
    use crate::schema::{mesh_groups as mg, tunnel_intents as ti};
    // A shared tunnel uses FEC if any owning mesh requests it; keep its explicit flag intact.
    let fec_tunnels = ti::table
        .inner_join(mg::table.on(ti::mesh_id.eq(mg::id)))
        .filter(ti::kind.eq("mesh"))
        .filter(mg::auto_wireguard_fec.eq(true))
        .select(ti::tunnel_id)
        .load::<i32>(conn)?
        .into_iter()
        .collect::<std::collections::HashSet<_>>();
    let faketcp_tunnels = ti::table
        .inner_join(mg::table.on(ti::mesh_id.eq(mg::id)))
        .filter(ti::kind.eq("mesh"))
        .filter(mg::auto_wireguard_faketcp.eq(true))
        .select(ti::tunnel_id)
        .load::<i32>(conn)?
        .into_iter()
        .collect::<std::collections::HashSet<_>>();
    let tunnels = get_wireguard_answers(conn, node_id_val)?;
    let port_decline = feature_support(conn, node_id_val)?.is_some_and(|features| features.wireguard_extended_answers);
    let tunnels = tunnels
        .into_iter()
        .map(|tunnel| {
            let self_p1 = tunnel.node_id_peer1 == node_id_val;
            let peer_node_id = if self_p1 {
                tunnel.node_id_peer2
            } else {
                tunnel.node_id_peer1
            };
            let local_endpoint = if self_p1 {
                tunnel.endpoint_peer1.clone()
            } else {
                tunnel.endpoint_peer2.clone()
            };
            let refresh = crate::refresh::load(conn, tunnel.id)?;
            Ok(cat4igp_shared::control::WireguardTunnelInfo {
                tunnel_id: tunnel.id,
                local_address: crate::wireguard_ipv4::load(conn, tunnel.id)?.map(|pair| pair[usize::from(!self_p1)]),
                peer_node_id,
                public_key: match crate::refresh::remote_key(&refresh, self_p1) { Some(key) => key, None => get_wireguard_pubkey(conn, peer_node_id)? },
                preferred_port: local_endpoint
                    .as_deref()
                    .and_then(|endpoint| endpoint.parse::<std::net::SocketAddr>().ok())
                    .map_or(0, |endpoint| endpoint.port()),
                remote_endpoint: if self_p1 {
                    tunnel.endpoint_peer2
                } else {
                    tunnel.endpoint_peer1
                },
                local_answered: if self_p1 {
                    WireguardAnswered::from_snapshot_code(tunnel.peer1_answered, port_decline)
                } else {
                    WireguardAnswered::from_snapshot_code(tunnel.peer2_answered, port_decline)
                },
                remote_response: if self_p1 {
                    WireguardAnswered::from_snapshot_code(tunnel.peer2_answered, port_decline)
                } else {
                    WireguardAnswered::from_snapshot_code(tunnel.peer1_answered, port_decline)
                },
                mtu: tunnel.mtu,
                endpoint_ipv6: tunnel.endpoint_ipv6,
                fec: tunnel.fec || fec_tunnels.contains(&tunnel.id),
                faketcp: tunnel.faketcp || faketcp_tunnels.contains(&tunnel.id),
                created_at: tunnel.created_at.and_utc().timestamp_millis(),
                updated_at: tunnel.updated_at.and_utc().timestamp_millis(),
                refresh_mode: refresh.mode,
                refresh: crate::refresh::snapshot(&refresh, self_p1),
            })
        })
        .collect::<Result<Vec<_>, diesel::result::Error>>()?;
    let l2tp_tunnels = l2tp_rows(conn)?.into_iter().filter(|t| t.node_id_peer1 == node_id_val || t.node_id_peer2 == node_id_val).map(|t| {
        let first = t.node_id_peer1 == node_id_val;
        cat4igp_shared::control::L2tpTunnelInfo {
            tunnel_id: t.id, peer_node_id: if first { t.node_id_peer2 } else { t.node_id_peer1 },
            local_endpoint: if first { t.endpoint_peer1.clone() } else { t.endpoint_peer2.clone() },
            remote_endpoint: if first { t.endpoint_peer2 } else { t.endpoint_peer1 },
            local_port: if first { t.udp_port_peer1 as u16 } else { t.udp_port_peer2 as u16 },
            remote_port: if first { t.udp_port_peer2 as u16 } else { t.udp_port_peer1 as u16 },
            local_session_id: if first { t.session_id_peer1 as u32 } else { t.session_id_peer2 as u32 },
            remote_session_id: if first { t.session_id_peer2 as u32 } else { t.session_id_peer1 as u32 },
            local_cookie: if first { t.cookie_peer1.clone() } else { t.cookie_peer2.clone() },
            remote_cookie: if first { t.cookie_peer2 } else { t.cookie_peer1 },
            security_mode: t.security_mode, wireguard_tunnel_id: t.wireguard_tunnel_id, mtu: t.mtu,
        }
    }).collect();
    let l2tp_v2_tunnels = l2tp_v2_rows(conn)?.into_iter().filter(|t| t.node_id_peer1 == node_id_val || t.node_id_peer2 == node_id_val).map(|t| {
        let first = t.node_id_peer1 == node_id_val;
        cat4igp_shared::control::L2tpV2TunnelInfo {
            tunnel_id: t.id, peer_node_id: if first { t.node_id_peer2 } else { t.node_id_peer1 },
            local_endpoint: if first { t.endpoint_peer1.clone() } else { t.endpoint_peer2.clone() },
            remote_endpoint: if first { t.endpoint_peer2 } else { t.endpoint_peer1 },
            local_port: if first { t.udp_port_peer1 as u16 } else { t.udp_port_peer2 as u16 },
            remote_port: if first { t.udp_port_peer2 as u16 } else { t.udp_port_peer1 as u16 },
            local_address: if first { t.address_peer1.clone() } else { t.address_peer2.clone() },
            remote_address: if first { t.address_peer2 } else { t.address_peer1 },
            secret: t.secret, mtu: t.mtu as u32, initiator: first, wireguard_tunnel_id: t.wireguard_tunnel_id,
        }
    }).collect();

    Ok(cat4igp_shared::control::TopologySnapshot {
        node_id: node_id_val,
        revision,
        tunnels,
        l2tp_tunnels,
        l2tp_v2_tunnels,
        l2tp_availability: None,
        openvpn_tunnels: crate::openvpn::snapshot(conn, node_id_val)?,
    })
}

fn answer_wireguard_tunnel(
    conn: &mut SqliteConnection,
    tunnel: &crate::models::WireguardTunnel,
    node_id_val: i32,
    endpoint: Option<&str>,
    parsed_endpoint: Option<std::net::SocketAddr>,
    decline_type: Option<i16>,
    applied_at: chrono::NaiveDateTime,
) -> QueryResult<bool> {
    use crate::schema::wireguard_tunnels::dsl::*;

    let first = tunnel.node_id_peer1 == node_id_val;
    let (previous_status, previous_endpoint) = if first {
        (tunnel.peer1_answered, tunnel.endpoint_peer1.as_deref())
    } else {
        (tunnel.peer2_answered, tunnel.endpoint_peer2.as_deref())
    };
    let status = decline_type.unwrap_or(WireguardAnswered::Answered.into());
    if previous_status == status
        && (previous_endpoint == endpoint
            || parsed_endpoint.is_some_and(|new| previous_endpoint.and_then(|old| old.parse().ok()) == Some(new)))
    {
        return Ok(false);
    }

    let target = wireguard_tunnels.find(tunnel.id);
    if first {
        diesel::update(target)
            .set((peer1_answered.eq(status), endpoint_peer1.eq(endpoint), updated_at.eq(applied_at)))
            .execute(conn)?;
    } else {
        diesel::update(target)
            .set((peer2_answered.eq(status), endpoint_peer2.eq(endpoint), updated_at.eq(applied_at)))
            .execute(conn)?;
    }
    Ok(true)
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct EnrollmentCommand {
    pub request: cat4igp_shared::control::EnrollmentRequest,
    pub node_id: i32,
    pub auth_key: String,
    pub applied_at: chrono::NaiveDateTime,
    pub response: cat4igp_shared::control::EnrollmentResponse,
    pub allocation: EnrollmentAllocation,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct EnrollmentAllocation {
    pub membership: Option<(i32, i32)>, // (explicit row ID, mesh ID)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    pub tunnels: Vec<(i32, i32, i32, bool)>, // (ID, peer, MTU, IPv6)
}

/// Leader/singleton preparation only: never called by ordered application.
pub fn prepare_enrollment_allocation(
    conn: &mut SqliteConnection,
    invitation: &str,
) -> Result<EnrollmentAllocation, diesel::result::Error> {
    use crate::schema::{invites, mesh_group_memberships as mm};
    let (mesh, group) = invites::table
        .filter(invites::code.eq(invitation))
        .select((invites::override_join_mesh, invites::mesh_group))
        .first::<(Option<i32>, Option<String>)>(conn)
        .optional()?.unwrap_or_default();
    let mesh = match mesh.filter(|id| *id != 0) {
        Some(id) => crate::schema::mesh_groups::table
            .find(id)
            .first::<crate::models::MeshGroup>(conn)
            .optional()?,
        None => None,
    };
    let mut allocation = EnrollmentAllocation {
        membership: None,
        group: None,
        tunnels: vec![],
    };
    if let Some(mesh) = mesh {
        let membership = mm::table
            .select(diesel::dsl::max(mm::id))
            .first::<Option<i32>>(conn)?
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(diesel::result::Error::RollbackTransaction)?;
        allocation.membership = Some((membership, mesh.id));
        allocation.group = group;
        if mesh.auto_wireguard {
            let mut id = next_management_id(conn, "tunnel")? - 1;
            for peer in mesh_peer_ids(conn, mesh.id, allocation.group.as_deref())? {
                for &ipv6 in mesh.endpoint_families() {
                    id = id
                        .checked_add(1)
                        .ok_or(diesel::result::Error::RollbackTransaction)?;
                    allocation
                        .tunnels
                        .push((id, peer, mesh.auto_wireguard_mtu, ipv6));
                }
            }
        }
    }
    Ok(allocation)
}

#[derive(diesel::QueryableByName)]
struct EnrollmentResult {
    #[diesel(sql_type = diesel::sql_types::Text)]
    peer_id: String,
    #[diesel(sql_type = diesel::sql_types::Text)]
    request_id: String,
    #[diesel(sql_type = diesel::sql_types::Text)]
    fingerprint: String,
    #[diesel(sql_type = diesel::sql_types::Text)]
    result: String,
}

fn json_error(error: serde_json::Error) -> diesel::result::Error {
    diesel::result::Error::DeserializationError(Box::new(error))
}

pub(crate) fn valid_wireguard_public_key(value: &str) -> bool {
    use base64::Engine;
    let mut key = [0u8; 32];
    if value.len() != 44 || base64::engine::general_purpose::STANDARD.decode_slice(value, &mut key).ok() != Some(32) {
        return false;
    }
    x25519_dalek::StaticSecret::from([0x42; 32])
        .diffie_hellman(&x25519_dalek::PublicKey::from(key))
        .was_contributory()
}

pub fn apply_enrollment(
    conn: &mut SqliteConnection,
    command: &EnrollmentCommand,
) -> Result<
    (
        cat4igp_shared::control::ControlResponse,
        Vec<cat4igp_shared::control::TopologySnapshot>,
    ),
    diesel::result::Error,
> {
    use crate::schema::{invites, node_control_identities, nodes};
    use cat4igp_shared::control::ControlResponse;
    use diesel::sql_types::Text;
    let request = &command.request;
    if request.request_id.len() > 256
        || request.client_peer_id.is_empty()
        || request.client_peer_id.len() > 256
        || request.node_name.is_empty()
        || request.node_name.len() > 256
        || request.invitation_code.is_empty()
        || request.invitation_code.len() > 256
        || request.client_signing_key.is_empty()
        || request.client_signing_key.len() > 1024
        || request.client_encryption_key.is_empty()
        || request.client_encryption_key.len() > 64
        || request.wireguard_public_key.is_empty()
        || request.wireguard_public_key.len() > 256
    {
        return Ok((
            ControlResponse::Rejected("invalid enrollment request".into()),
            vec![],
        ));
    }
    // Store the exact bounded request, not a lossy hash; never log this secret-bearing row.
    let fingerprint = serde_json::to_string(request).map_err(json_error)?;
    conn.transaction(|conn| {
        // ponytail: lifetime identity-scoped dedup, one enrollment per peer; add retention only with identity recovery.
        if identity_revoked(conn, &request.client_peer_id)? {
            return Ok((ControlResponse::Rejected("identity permanently revoked".into()), vec![]));
        }
        if let Some(previous) = diesel::sql_query("SELECT substr(key,27) AS peer_id, json_extract(value,'$.request_id') AS request_id, json_extract(value,'$.fingerprint') AS fingerprint, json_extract(value,'$.result') AS result FROM application_kv WHERE key = ?")
            .bind::<Text, _>(format!("control_enrollment_result/{}", request.client_peer_id))
            .get_result::<EnrollmentResult>(conn).optional()? {
            return Ok((if previous.peer_id == request.client_peer_id && previous.request_id == request.request_id && previous.fingerprint == fingerprint {
                serde_json::from_str(&previous.result).map_err(json_error)?
            } else {
                ControlResponse::Rejected("enrollment identity or request ID reused with different request".into())
            }, vec![]));
        }
        if !valid_wireguard_public_key(&request.wireguard_public_key) {
            return Ok((ControlResponse::Rejected("invalid enrollment request".into()), vec![]));
        }
        let inv = invites::table.filter(invites::code.eq(&request.invitation_code)).select(Invite::as_select()).first::<Invite>(conn).optional()?;
        let mesh = inv.as_ref().and_then(|inv| inv.override_join_mesh).filter(|id| *id != 0);
        let group = inv.as_ref().and_then(|inv| inv.mesh_group.as_deref());
        let mesh = mesh.map(|id| crate::schema::mesh_groups::table.find(id).first::<crate::models::MeshGroup>(conn).optional()).transpose()?;
        let mesh_valid = match &mesh {
            Some(Some(mesh)) => valid_mesh_group(&mesh.topology, group),
            Some(None) => false,
            None => group.is_none(),
        };
        let mesh = mesh.flatten();
        let allocation_valid = if mesh_valid {
            let expected = if let Some(mesh) = &mesh {
                mesh_peer_ids(conn, mesh.id, group)?.into_iter().flat_map(|peer|
                    mesh.endpoint_families().iter().map(move |&ipv6| (peer, mesh.auto_wireguard_mtu, ipv6))).collect::<Vec<_>>()
            } else { vec![] };
            let mut ids = std::collections::BTreeSet::new();
            let next_tunnel = next_management_id(conn, "tunnel")?;
            command.node_id >= next_management_id(conn, "node")? && !command.auth_key.is_empty()
                && command.allocation.membership.map(|(id, mesh)| (id > 0, mesh)) == mesh.as_ref().map(|mesh| (true, mesh.id))
                && command.allocation.group.as_deref() == group
                && command.allocation.tunnels.iter().map(|&(_, peer, mtu, ipv6)| (peer, mtu, ipv6)).collect::<Vec<_>>() == expected
                && command.allocation.tunnels.iter().all(|&(id, _, _, _)| id >= next_tunnel && ids.insert(id))
        } else { false };
        let mut allocation_available = nodes::table.find(command.node_id)
            .select(nodes::id).first::<i32>(conn).optional()?.is_none();
        if let Some((id, _)) = command.allocation.membership {
            allocation_available &= crate::schema::mesh_group_memberships::table.find(id)
                .select(crate::schema::mesh_group_memberships::id).first::<i32>(conn).optional()?.is_none();
        }
        for &(id, _, _, _) in &command.allocation.tunnels {
            allocation_available &= crate::schema::wireguard_tunnels::table.find(id)
                .select(crate::schema::wireguard_tunnels::id).first::<i32>(conn).optional()?.is_none();
        }
        let mut snapshots = vec![];
        let response = if control_identity_for_peer(conn, &request.client_peer_id).optional()?.is_some() {
            ControlResponse::Rejected("control identity already enrolled".into())
        } else if let Some(inv) = inv.as_ref().filter(|inv| {
            allocation_valid && allocation_available && inv.expires_at.is_none_or(|expiry| expiry > command.applied_at)
                && inv.max_uses.is_none_or(|max| inv.used_count < max)
        }) {
            diesel::update(invites::table.find(inv.id)).set(invites::used_count.eq(invites::used_count + 1)).execute(conn)?;
            diesel::insert_into(nodes::table).values((nodes::id.eq(command.node_id), nodes::name.eq(&request.node_name), nodes::auth_key.eq(&command.auth_key), nodes::created_at.eq(command.applied_at))).execute(conn)?;
            diesel::insert_into(node_control_identities::table).values((node_control_identities::node_id.eq(command.node_id), node_control_identities::peer_id.eq(&request.client_peer_id), node_control_identities::signing_key.eq(&request.client_signing_key), node_control_identities::encryption_key.eq(&request.client_encryption_key), node_control_identities::created_at.eq(command.applied_at), node_control_identities::updated_at.eq(command.applied_at))).execute(conn)?;
            diesel::sql_query("INSERT INTO application_kv(key,value) VALUES(?,json_object('public_key',?,'created_at',?))")
                .bind::<diesel::sql_types::Text, _>(format!("wireguard_key/{}", command.node_id))
                .bind::<diesel::sql_types::Text, _>(&request.wireguard_public_key)
                .bind::<diesel::sql_types::Timestamp, _>(command.applied_at).execute(conn)?;
            if let Some((id, mesh_id)) = command.allocation.membership {
                diesel::insert_into(crate::schema::mesh_group_memberships::table).values((
                    crate::schema::mesh_group_memberships::id.eq(id),
                    crate::schema::mesh_group_memberships::mesh_group_id.eq(mesh_id),
                    crate::schema::mesh_group_memberships::node_id.eq(command.node_id),
                    crate::schema::mesh_group_memberships::created_at.eq(command.applied_at),
                    crate::schema::mesh_group_memberships::mesh_group.eq(group),
                )).execute(conn)?;
            }
            for &(id, peer, mtu, ipv6) in &command.allocation.tunnels {
                use crate::schema::wireguard_tunnels::dsl as wt;
                diesel::insert_into(wt::wireguard_tunnels).values((wt::id.eq(id),
                    wt::node_id_peer1.eq(command.node_id), wt::node_id_peer2.eq(peer),
                    wt::mtu.eq(mtu), wt::endpoint_ipv6.eq(ipv6),
                    wt::created_at.eq(command.applied_at), wt::updated_at.eq(command.applied_at))).execute(conn)?;
                crate::wireguard_ipv4::ensure(conn, id)?;
                if let Some((_, mesh_id)) = command.allocation.membership {
                    diesel::sql_query("INSERT INTO tunnel_intents(tunnel_id,kind,mesh_id) VALUES (?,'mesh',?)")
                        .bind::<diesel::sql_types::Integer,_>(id).bind::<diesel::sql_types::Integer,_>(mesh_id).execute(conn)?;
                }
            }
            let mut affected: std::collections::BTreeSet<_> = tunnel_node_ids_for_node(conn, command.node_id)?.into_iter().collect();
            if command.allocation.membership.is_some() {
                crate::mesh_l2tp::reconcile(conn, Some(command.node_id))?;
                affected.extend(crate::mesh_openvpn::reconcile(conn, Some(command.node_id), command.applied_at)?);
            }
            for node_id in affected {
                let revision = bump_control_revision_at(conn, node_id, command.applied_at)?;
                snapshots.push(topology_snapshot(conn, node_id, revision)?);
            }
            let mut result = command.response.clone();
            result.node_id = command.node_id;
            result.topology_revision = control_identity_for_node(conn, command.node_id)?.topology_revision;
            ControlResponse::Enrolled(result)
        } else {
            ControlResponse::Rejected("enrollment rejected".into())
        };
        if matches!(response, ControlResponse::Enrolled(_)) {
            diesel::sql_query("INSERT INTO application_kv (key, value) VALUES (?, json_object('request_id', ?, 'fingerprint', ?, 'result', ?))")
                .bind::<Text, _>(format!("control_enrollment_result/{}", request.client_peer_id)).bind::<Text, _>(&request.request_id)
                .bind::<Text, _>(&fingerprint).bind::<Text, _>(serde_json::to_string(&response).map_err(json_error)?)
                .execute(conn)?;
        }
        Ok((response, snapshots))
    })
}

/// Chosen at ingress; ordered application performs no clock or randomness reads.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AnswerCommand {
    pub node_id: i32,
    pub request_id: String,
    pub answer: cat4igp_shared::control::TunnelAnswer,
    pub applied_at: chrono::NaiveDateTime,
}

#[derive(diesel::QueryableByName)]
struct AnswerResult {
    #[diesel(sql_type = diesel::sql_types::Text)]
    fingerprint: String,
    #[diesel(sql_type = diesel::sql_types::Text)]
    result: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AnswerOutcome {
    /// Recipients are present only when this invocation changed topology.
    Accepted(Option<(i32, i32)>),
    Rejected(String),
}

fn endpoint_conflicts_with_underlay(
    conn: &mut SqliteConnection,
    endpoint: std::net::SocketAddr,
) -> QueryResult<bool> {
    let conflicts = |a: &str, b: &str| {
        [a, b].iter().any(|s| s.parse::<std::net::IpAddr>().ok() == Some(endpoint.ip()))
    };
    Ok(l2tp_v2_rows(conn)?.iter().any(|r| r.wireguard_tunnel_id.is_some() && conflicts(&r.endpoint_peer1, &r.endpoint_peer2))
        || all_l2tp_rows(conn)?.iter().any(|r| r.wireguard_tunnel_id.is_some() && conflicts(&r.endpoint_peer1, &r.endpoint_peer2)))
}

fn apply_new_answer(conn: &mut SqliteConnection, command: &AnswerCommand) -> QueryResult<AnswerOutcome> {
    use crate::schema::wireguard_tunnels::dsl::wireguard_tunnels;
    use cat4igp_shared::control::RefreshStage;

    let answer = &command.answer;
    let tunnel = wireguard_tunnels.find(answer.tunnel_id).first::<crate::models::WireguardTunnel>(conn).optional()?;
    let Some(tunnel) = tunnel.filter(|t| [t.node_id_peer1, t.node_id_peer2].contains(&command.node_id)) else {
        return Ok(AnswerOutcome::Rejected("unknown tunnel or unauthorized peer".into()));
    };
    let state = crate::refresh::load(conn, tunnel.id)?;
    let changed = if let Some(refresh) = &answer.refresh {
        if answer.endpoint.is_some() || answer.decline_type.is_some() {
            return Ok(AnswerOutcome::Rejected("refresh answer cannot include a legacy answer".into()));
        }
        if refresh.stage == RefreshStage::Offer && state.mode != cat4igp_shared::control::RefreshMode::DualLink
            && !crate::refresh::has_pending(&state) {
            for peer in [tunnel.node_id_peer1, tunnel.node_id_peer2] {
                if !feature_support(conn, peer)?.is_some_and(|features| features.wireguard_port_rotation && features.refresh_dual_link) {
                    return Ok(AnswerOutcome::Rejected("both peers must support WireGuard port rotation".into()));
                }
            }
        }
        if !matches!(refresh.stage, RefreshStage::Abort | RefreshStage::RolledBack)
            && let Err(reason) = validate_answer_features(conn, command.node_id, &tunnel, &state)
        {
            return Ok(AnswerOutcome::Rejected(reason));
        }
        if let Some(endpoint) = refresh.offer.as_ref().and_then(|o| o.endpoint.parse().ok())
            && endpoint_conflicts_with_underlay(conn, endpoint)?
        {
            return Ok(AnswerOutcome::Rejected("invalid tunnel endpoint".into()));
        }
        if let Err(reason) = crate::refresh::apply(conn, &tunnel, command.node_id, refresh, command.applied_at)? {
            return Ok(AnswerOutcome::Rejected(reason));
        }
        true
    } else {
        if crate::refresh::has_pending(&state) {
            return Ok(AnswerOutcome::Rejected("refresh in progress".into()));
        }
        if answer.decline_type.is_some_and(|value| !matches!(WireguardAnswered::from(value),
            WireguardAnswered::RejectedGeneric | WireguardAnswered::RejectedNoIpStack | WireguardAnswered::RejectedPortExhausted)) {
            return Ok(AnswerOutcome::Rejected("invalid decline type".into()));
        }
        let endpoint = answer.endpoint.as_deref();
        let parsed_endpoint = endpoint.and_then(|value| value.parse::<std::net::SocketAddr>().ok());
        if endpoint.is_some() {
            let Some(parsed) = parsed_endpoint else {
                return Ok(AnswerOutcome::Rejected("invalid tunnel endpoint".into()));
            };
            if parsed.ip().is_unspecified() || parsed.ip().is_multicast()
                || tunnel.endpoint_ipv6 != parsed.is_ipv6() || endpoint_conflicts_with_underlay(conn, parsed)?
            {
                return Ok(AnswerOutcome::Rejected("invalid tunnel endpoint".into()));
            }
            if let Err(reason) = validate_answer_features(conn, command.node_id, &tunnel, &state) {
                return Ok(AnswerOutcome::Rejected(reason));
            }
        }
        answer_wireguard_tunnel(conn, &tunnel, command.node_id, endpoint, parsed_endpoint, answer.decline_type, command.applied_at)?
    };
    if !changed {
        return Ok(AnswerOutcome::Accepted(None));
    }
    let (a, b) = (tunnel.node_id_peer1, tunnel.node_id_peer2);
    bump_control_revision_at(conn, a, command.applied_at)?;
    if a != b {
        bump_control_revision_at(conn, b, command.applied_at)?;
    }
    Ok(AnswerOutcome::Accepted(Some((a, b))))
}

pub fn apply_answer(
    conn: &mut SqliteConnection,
    command: &AnswerCommand,
) -> QueryResult<AnswerOutcome> {
    use diesel::sql_types::{Text, Timestamp};
    if command.request_id.is_empty() || command.request_id.len() > 256 {
        return Ok(AnswerOutcome::Rejected("invalid request ID".into()));
    }
    // Exact canonical semantic content avoids hash collisions and excludes retry-local time.
    let fingerprint = serde_json::to_string(&command.answer)
        .map_err(|e| diesel::result::Error::SerializationError(Box::new(e)))?;
    let receipt_key = format!("control_answer_result/{}/{}", command.node_id, command.request_id);
    conn.transaction(|conn| {
        diesel::sql_query("DELETE FROM application_kv WHERE substr(key,1,22)='control_answer_result/' AND json_extract(value,'$.expires_at') <= ?")
            .bind::<Timestamp, _>(command.applied_at)
            .execute(conn)?;
        if let Some(previous) = diesel::sql_query("SELECT json_extract(value,'$.fingerprint') AS fingerprint, json_extract(value,'$.result') AS result FROM application_kv WHERE key = ?")
            .bind::<Text, _>(&receipt_key)
            .get_result::<AnswerResult>(conn).optional()?
        {
            return Ok(if previous.fingerprint != fingerprint {
                AnswerOutcome::Rejected("request ID reused with different answer".into())
            } else if previous.result == "accepted" {
                AnswerOutcome::Accepted(None)
            } else {
                AnswerOutcome::Rejected(previous.result)
            });
        }
        let outcome = apply_new_answer(conn, command)?;
        let result = match &outcome {
            AnswerOutcome::Accepted(_) => "accepted",
            AnswerOutcome::Rejected(reason) => reason.as_str(),
        };
        // ponytail: 24-hour durable answer retries; extend with replicated client retry contracts before HA rollout.
        let expires_at = command.applied_at.checked_add_signed(chrono::Duration::hours(24))
            .ok_or(diesel::result::Error::RollbackTransaction)?;
        diesel::sql_query("INSERT INTO application_kv (key, value) VALUES (?, json_object('fingerprint', ?, 'result', ?, 'expires_at', ?))")
            .bind::<Text, _>(&receipt_key)
            .bind::<Text, _>(&fingerprint)
            .bind::<Text, _>(result)
            .bind::<Timestamp, _>(expires_at)
            .execute(conn)?;
        Ok(outcome)
    })
}

pub fn tunnel_peer_node_ids(
    conn: &mut SqliteConnection,
    tunnel_id_val: i32,
) -> Result<(i32, i32), diesel::result::Error> {
    use crate::schema::wireguard_tunnels::dsl::*;

    wireguard_tunnels
        .filter(id.eq(tunnel_id_val))
        .select((node_id_peer1, node_id_peer2))
        .first(conn)
}

pub fn tunnel_node_ids_for_node(
    conn: &mut SqliteConnection,
    node_id_val: i32,
) -> Result<Vec<i32>, diesel::result::Error> {
    use crate::schema::wireguard_tunnels::dsl::*;

    let pairs = wireguard_tunnels
        .filter(
            node_id_peer1
                .eq(node_id_val)
                .or(node_id_peer2.eq(node_id_val)),
        )
        .select((node_id_peer1, node_id_peer2))
        .load::<(i32, i32)>(conn)?;
    let mut node_ids = vec![node_id_val];
    for (peer1, peer2) in pairs {
        for node_id in [peer1, peer2] {
            if !node_ids.contains(&node_id) {
                node_ids.push(node_id);
            }
        }
    }
    node_ids.sort_unstable();
    Ok(node_ids)
}

pub(crate) fn valid_mesh_group(topology: &str, group: Option<&str>) -> bool {
    matches!((topology, group), ("full", None) | ("bipartite", Some("a" | "b")))
}

pub(crate) fn mesh_group_error(topology: &str) -> &'static str {
    if topology == "bipartite" { "A/B mesh group requires group A or B" } else { "full-mesh group does not take an A/B group" }
}

fn mesh_peer_ids(conn: &mut SqliteConnection, mesh: i32, group: Option<&str>) -> QueryResult<Vec<i32>> {
    use crate::schema::{mesh_group_memberships as members, nodes};
    let mut peers = members::table.inner_join(nodes::table.on(members::node_id.eq(nodes::id)))
        .filter(members::mesh_group_id.eq(mesh)).select(members::node_id).order(members::node_id).into_boxed();
    if let Some(group) = group { peers = peers.filter(members::mesh_group.ne(group)); }
    peers.load(conn)
}

pub fn get_mesh_members(
    conn: &mut SqliteConnection,
    mesh_id_val: i32,
) -> Result<Vec<crate::models::Node>, diesel::result::Error> {
    use crate::schema::mesh_group_memberships::dsl as mm_dsl;
    use crate::schema::nodes::dsl as nodes_dsl;

    let results = mm_dsl::mesh_group_memberships
        .inner_join(nodes_dsl::nodes.on(mm_dsl::node_id.eq(nodes_dsl::id)))
        .filter(mm_dsl::mesh_group_id.eq(mesh_id_val))
        .select(crate::models::Node::as_select())
        .load::<crate::models::Node>(conn)?;

    Ok(results)
}

pub fn get_joined_meshes(
    conn: &mut SqliteConnection,
    node_id_val: i32,
) -> Result<Vec<crate::models::MeshGroup>, diesel::result::Error> {
    use crate::schema::mesh_group_memberships::dsl as mm_dsl;
    use crate::schema::mesh_groups::dsl as mg_dsl;

    let results = mm_dsl::mesh_group_memberships
        .filter(mm_dsl::node_id.eq(node_id_val))
        .inner_join(mg_dsl::mesh_groups.on(mm_dsl::mesh_group_id.eq(mg_dsl::id)))
        .select(crate::models::MeshGroup::as_select())
        .load::<crate::models::MeshGroup>(conn)?;

    Ok(results)
}

pub fn join_mesh(
    conn: &mut SqliteConnection,
    node_id_val: i32,
    mesh_id_val: i32,
) -> Result<(), diesel::result::Error> {
    join_mesh_at(
        conn,
        node_id_val,
        mesh_id_val,
        None,
        chrono::Utc::now().naive_utc(),
    )
}

pub(crate) fn join_mesh_at(
    conn: &mut SqliteConnection,
    node_id_val: i32,
    mesh_id_val: i32,
    group: Option<cat4igp_shared::rest::operator::MeshGroup>,
    applied_at: chrono::NaiveDateTime,
) -> Result<(), diesel::result::Error> {
    use crate::schema::mesh_group_memberships;
    use crate::schema::mesh_group_memberships::dsl as mgm_dsl;
    use crate::schema::mesh_groups::dsl as mg_dsl;

    let mesh_exists = mg_dsl::mesh_groups
        .filter(mg_dsl::id.eq(mesh_id_val))
        .first::<crate::models::MeshGroup>(conn)
        .optional()?;

    let mesh = mesh_exists.ok_or(diesel::result::Error::NotFound)?;
    let group = group.map(|group| group.as_str());
    if !valid_mesh_group(&mesh.topology, group) { return Err(diesel::result::Error::RollbackTransaction); }

    let new_membership = crate::models::NewMeshGroupMembership {
        mesh_group_id: mesh_id_val,
        node_id: node_id_val,
    };

    if diesel::insert_into(mesh_group_memberships::table)
        .values((&new_membership, mgm_dsl::created_at.eq(applied_at), mgm_dsl::mesh_group.eq(group)))
        .on_conflict((mgm_dsl::mesh_group_id, mgm_dsl::node_id))
        .do_nothing()
        .execute(conn)? == 0
    {
        return Ok(());
    }

    if mesh.auto_wireguard {
        let peers = mesh_peer_ids(conn, mesh_id_val, group)?;
        let share = mesh_tunnel_sharing(conn, mesh_id_val)?;

        for peer in peers {
            if peer != node_id_val {
                for &ipv6 in mesh.endpoint_families() {
                    attach_mesh_wireguard(conn, &mesh, share, (node_id_val, peer), ipv6, applied_at)?;
                }
            }
        }
        crate::mesh_l2tp::reconcile(conn, Some(node_id_val))?;
    }

    Ok(())
}

pub fn leave_mesh(
    conn: &mut SqliteConnection,
    node_id_val: i32,
    mesh_id_val: i32,
) -> Result<(), diesel::result::Error> {
    use crate::schema::mesh_group_memberships::dsl::*;

    diesel::delete(
        mesh_group_memberships
            .filter(node_id.eq(node_id_val))
            .filter(mesh_group_id.eq(mesh_id_val)),
    )
    .execute(conn)?;
    crate::mesh_l2tp::reconcile(conn, Some(node_id_val))?;

    Ok(())
}

pub fn create_mesh_group(
    conn: &mut SqliteConnection,
    name_val: &str,
    auto_wg: bool,
    auto_wg_mtu: i32,
) -> Result<i32, diesel::result::Error> {
    use crate::schema::mesh_groups;

    let new_mesh = crate::models::NewMeshGroup {
        name: name_val,
        auto_wireguard: auto_wg,
        auto_wireguard_mtu: auto_wg_mtu,
    };

    let result = diesel::insert_into(mesh_groups::table)
        .values((
            &new_mesh,
            mesh_groups::id.eq(next_management_id(conn, "mesh")?),
            mesh_groups::created_at.eq(chrono::Utc::now().naive_utc()),
        ))
        .get_result::<crate::models::MeshGroup>(conn)?;

    let mesh_id = result.id;

    Ok(mesh_id)
}

pub fn delete_mesh_group(
    conn: &mut SqliteConnection,
    mesh_id_val: i32,
) -> Result<(), diesel::result::Error> {
    use crate::schema::mesh_group_memberships::dsl as mgm_dsl;
    use crate::schema::mesh_groups::dsl::*;

    diesel::delete(mgm_dsl::mesh_group_memberships.filter(mgm_dsl::mesh_group_id.eq(mesh_id_val)))
        .execute(conn)?;

    diesel::delete(mesh_groups.filter(id.eq(mesh_id_val))).execute(conn)?;
    crate::mesh_l2tp::reconcile(conn, None)?;

    Ok(())
}

pub fn get_setting(
    conn: &mut SqliteConnection,
    key_val: &str,
) -> Result<String, diesel::result::Error> {
    use crate::schema::settings::dsl::*;

    let result = settings
        .filter(key.eq(key_val))
        .select(value)
        .first::<String>(conn)?;

    Ok(result)
}

pub fn set_setting(
    conn: &mut SqliteConnection,
    key_val: &str,
    value_val: &str,
) -> Result<(), diesel::result::Error> {
    use crate::schema::settings;
    use crate::schema::settings::dsl::*;

    let new_setting = crate::models::NewSetting {
        key: key_val,
        value: value_val,
    };

    diesel::insert_into(settings::table)
        .values((
            &new_setting,
            created_at.eq(chrono::Utc::now().naive_utc()),
            updated_at.eq(chrono::Utc::now().naive_utc()),
        ))
        .on_conflict(key)
        .do_update()
        .set((
            value.eq(value_val),
            updated_at.eq(chrono::Utc::now().naive_utc()),
        ))
        .execute(conn)?;

    Ok(())
}
