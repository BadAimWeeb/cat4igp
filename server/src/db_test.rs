use super::*;
use diesel::{connection::SimpleConnection, migration::MigrationSource};

#[test]
fn capability_reports_distinguish_unknown_and_unsupported() {
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    migrate(&mut conn, true).unwrap();
    assert_eq!(feature_support(&mut conn, 7).unwrap(), None);
    let mut features = cat4igp_shared::control::FeatureSupport::default();
    set_feature_support(&mut conn, 7, features).unwrap();
    assert_eq!(feature_support(&mut conn, 7).unwrap(), Some(features));
    features.wireguard = true;
    set_feature_support(&mut conn, 7, features).unwrap();
    assert_eq!(feature_support(&mut conn, 7).unwrap(), Some(features));
}

#[test]
fn mesh_policy_edit_retains_shared_links_and_reconciles_l2tp() {
    use crate::admin::{Action, Mutation, Operation, apply, read};
    use cat4igp_shared::control::FeatureSupport;
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    migrate(&mut conn, true).unwrap();
    conn.batch_execute("INSERT INTO nodes(id,name,auth_key) VALUES(1,'a','a'),(2,'b','b'),(3,'c','c');
        INSERT INTO node_control_identities(node_id,peer_id,signing_key,encryption_key) SELECT id,name,auth_key,auth_key FROM nodes;
        INSERT INTO application_kv SELECT 'wireguard_key/' || id,json_object('public_key',auth_key,'created_at','2026-01-01') FROM nodes;").unwrap();
    let features = FeatureSupport { wireguard: true, l2tp_v2: true, l2tp_v3: true, ..Default::default() };
    for node in 1..=3 { set_feature_support(&mut conn, node, features).unwrap(); }
    let run = |conn: &mut SqliteConnection, key: &str, action: serde_json::Value| {
        apply(conn, &Mutation { request_id: key.into(), action: serde_json::from_value::<Action>(action).unwrap(), applied_at: chrono::Utc::now().naive_utc() }).unwrap()
    };
    use serde_json::json;
    run(&mut conn, "create", json!({"action":"create_mesh","name":"mesh","topology":"bipartite","auto_wireguard":false,"mtu":0})).unwrap();
    for (node, group) in [(1,"a"),(2,"b"),(3,"a")] {
        run(&mut conn, &format!("join-{node}"), json!({"action":"add_membership","mesh_id":1,"node_id":node,"group":group})).unwrap();
    }
    run(&mut conn, "manual", json!({"action":"create_wireguard_tunnel","node_id_peer1":1,"node_id_peer2":2,"ipv6":false,"mtu":1420})).unwrap();
    assert!(run(&mut conn, "bad-enable", json!({"action":"update_mesh","id":1,"auto_l2tp_v2":true})).is_err());
    assert!(run(&mut conn, "bad-mtu", json!({"action":"update_mesh","id":1,"auto_wireguard":true,"auto_l2tp_v3":true,"auto_l2tp_v3_mtu":575})).is_err());
    run(&mut conn, "enable", json!({"action":"update_mesh","id":1,"auto_wireguard":true,"wireguard_family":"both","auto_l2tp_v2":true,"auto_l2tp_v2_mtu":1350,"auto_l2tp_v3":true,"auto_l2tp_v3_mtu":1300})).unwrap();
    let inventory = |conn: &mut SqliteConnection| read(conn, Operation::Inventory).unwrap();
    let before = inventory(&mut conn);
    assert_eq!(before["tunnels"].as_array().unwrap().len(), 4);
    assert_eq!(before["tunnels"][0]["intents"].as_array().unwrap().len(), 2);
    for key in ["l2tp_v2_tunnels", "l2tp_tunnels"] {
        assert_eq!(before[key].as_array().unwrap().len(), 4);
    }
    assert!(topology_snapshot(&mut conn, 1, 0).unwrap().tunnels.iter().all(|t| t.peer_node_id == 2));
    run(&mut conn, "narrow", json!({"action":"update_mesh","id":1,"wireguard_family":"ipv6","auto_l2tp_v2":true,"auto_l2tp_v3":false})).unwrap();
    let narrowed = inventory(&mut conn);
    assert_eq!(narrowed["tunnels"].as_array().unwrap().len(), 3);
    assert_eq!(narrowed["tunnels"][0]["intents"], json!([{"kind":"manual","mesh_id":null}]));
    assert_eq!(narrowed["l2tp_tunnels"], json!([]));
    let v2 = narrowed["l2tp_v2_tunnels"].as_array().unwrap();
    assert_eq!(v2.len(), 2);
    assert!(v2.iter().all(|t| t["mtu"] == 1380 && t["wireguard_tunnel_id"] != 1));
    run(&mut conn, "disable", json!({"action":"update_mesh","id":1,"auto_wireguard":false})).unwrap();
    let disabled = inventory(&mut conn);
    assert_eq!(disabled["tunnels"].as_array().unwrap().len(), 1);
    assert_eq!(disabled["l2tp_v2_tunnels"], json!([]));
    assert_eq!(disabled["meshes"][0]["auto_l2tp_v2"], false);
    assert_eq!(disabled["memberships"], before["memberships"]);
}

#[test]
fn openvpn_family_migration_preserves_legacy_links_and_guards_downgrade() {
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    let mut migrations = <EmbeddedMigrations as MigrationSource<diesel::sqlite::Sqlite>>::migrations(&MIGRATIONS).unwrap();
    migrations.sort_by(|a, b| a.name().version().cmp(&b.name().version()));
    let target = migrations.iter().position(|m| m.name().version().to_string() == "202612030000030000").unwrap();
    assert!(conn.applied_migrations().unwrap().is_empty());
    conn.run_migrations(&migrations[..target]).unwrap();
    conn.batch_execute("INSERT INTO openvpn_tunnels VALUES(1,1,2,52000,'{\"listener_bind\":\"[::]:52000\"}');
        INSERT INTO mesh_openvpn_policy VALUES(1); INSERT INTO mesh_openvpn_links VALUES(1,2,1,0);").unwrap();
    conn.run_migrations(&migrations[target..=target]).unwrap();
    conn.batch_execute("CREATE TEMP TABLE family_check(ok INTEGER CHECK(ok=1));
        INSERT INTO family_check SELECT count(*)=1 FROM mesh_openvpn_policy WHERE mesh_id=1 AND family='both';
        INSERT INTO family_check SELECT count(*)=1 FROM mesh_openvpn_links WHERE tunnel_id=1 AND ipv6=1 AND active=0;
        UPDATE mesh_openvpn_policy SET family='ipv6' WHERE mesh_id=1;").unwrap();
    assert!(conn.revert_last_migration(MIGRATIONS).is_err());
    conn.batch_execute("UPDATE mesh_openvpn_policy SET family='both' WHERE mesh_id=1;
        INSERT INTO openvpn_tunnels VALUES(2,1,2,52001,'{\"listener_bind\":\"0.0.0.0:52001\"}');
        INSERT INTO mesh_openvpn_links(peer_a,peer_b,tunnel_id,ipv6) VALUES(1,2,2,0);").unwrap();
    assert!(conn.revert_last_migration(MIGRATIONS).is_err());
    conn.batch_execute("DELETE FROM openvpn_tunnels WHERE id=2;").unwrap();
    conn.revert_last_migration(MIGRATIONS).unwrap();
    conn.batch_execute("INSERT INTO family_check SELECT count(*)=1 FROM mesh_openvpn_links WHERE tunnel_id=1 AND active=0;").unwrap();
}

#[test]
fn openvpn_mtu_migration_defaults_and_guards_downgrade() {
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    let mut migrations = <EmbeddedMigrations as MigrationSource<diesel::sqlite::Sqlite>>::migrations(&MIGRATIONS).unwrap();
    migrations.sort_by(|a, b| a.name().version().cmp(&b.name().version()));
    let target = migrations.iter().position(|m| m.name().version().to_string() == "202612030000040000").unwrap();
    assert!(conn.applied_migrations().unwrap().is_empty());
    conn.run_migrations(&migrations[..target]).unwrap();
    conn.batch_execute("INSERT INTO mesh_openvpn_policy(mesh_id,family) VALUES(1,'ipv6');").unwrap();
    conn.run_migrations(&migrations[target..=target]).unwrap();
    assert_eq!(crate::mesh_openvpn::policy(&mut conn, 1).unwrap(), Some(("ipv6".into(), 1500)));
    conn.batch_execute("UPDATE mesh_openvpn_policy SET mtu=9000 WHERE mesh_id=1;").unwrap();
    assert!(conn.revert_last_migration(MIGRATIONS).is_err());
    conn.batch_execute("UPDATE mesh_openvpn_policy SET mtu=1500 WHERE mesh_id=1;
        INSERT INTO openvpn_tunnels VALUES(1,1,2,52000,'{\"mtu\":9000}');").unwrap();
    assert!(conn.revert_last_migration(MIGRATIONS).is_err());
    conn.batch_execute("DELETE FROM openvpn_tunnels WHERE id=1;").unwrap();
    conn.revert_last_migration(MIGRATIONS).unwrap();
}

#[test]
fn manual_auto_openvpn_migration_preserves_mesh_state_and_guards_requests() {
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    let mut migrations = <EmbeddedMigrations as MigrationSource<diesel::sqlite::Sqlite>>::migrations(&MIGRATIONS).unwrap();
    migrations.sort_by(|a, b| a.name().version().cmp(&b.name().version()));
    let target = migrations.iter().position(|m| m.name().version().to_string() == "202612030000050000").unwrap();
    assert!(conn.applied_migrations().unwrap().is_empty());
    conn.run_migrations(&migrations[..target]).unwrap();
    conn.batch_execute("INSERT INTO openvpn_tunnels VALUES(1,1,2,52000,'{\"mtu\":1500,\"listener_address\":\"169.254.1.0\",\"dialer_address\":\"169.254.1.1\"}');
        INSERT INTO mesh_openvpn_links VALUES(1,2,1,0,1,1);
        INSERT INTO mesh_openvpn_failed_endpoints VALUES(1,'[2001:db8::1]:443',300);").unwrap();
    conn.run_migrations(&migrations[target..=target]).unwrap();
    conn.batch_execute("CREATE TEMP TABLE auto_openvpn_check(ok INTEGER CHECK(ok=1));
        INSERT INTO auto_openvpn_check SELECT count(*)=1 FROM automatic_openvpn_links WHERE tunnel_id=1 AND active=0 AND ipv6=1 AND stun_tcp=1 AND mesh_managed=1 AND manual_auto=0;
        INSERT INTO auto_openvpn_check SELECT count(*)=1 FROM openvpn_failed_endpoints WHERE tunnel_id=1 AND retry_after=300;
        INSERT INTO auto_openvpn_check SELECT count(*)=1 FROM tunnel_id_registry WHERE id=1 AND kind='openvpn';").unwrap();
    crate::mesh_openvpn::request_manual(&mut conn, [1, 2], false, 1500, false).unwrap();
    assert!(conn.revert_last_migration(MIGRATIONS).is_err());
    crate::mesh_openvpn::delete_manual(&mut conn, 2).unwrap();
    conn.revert_last_migration(MIGRATIONS).unwrap();
    conn.batch_execute("INSERT INTO auto_openvpn_check SELECT count(*)=1 FROM mesh_openvpn_links WHERE tunnel_id=1 AND active=0 AND ipv6=1 AND stun_tcp=1;
        INSERT INTO auto_openvpn_check SELECT count(*)=1 FROM mesh_openvpn_failed_endpoints WHERE tunnel_id=1 AND retry_after=300;
        INSERT INTO auto_openvpn_check SELECT count(*)=1 FROM tunnel_id_registry WHERE id=1 AND kind='openvpn';").unwrap();
    assert_eq!(next_management_id(&mut conn, "tunnel").unwrap(), 3);
}

#[test]
fn global_tunnel_ids_remap_and_allocate() {
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    let mut migrations = <EmbeddedMigrations as MigrationSource<diesel::sqlite::Sqlite>>::migrations(&MIGRATIONS).unwrap();
    migrations.sort_by(|a, b| a.name().version().cmp(&b.name().version()));
    let target = migrations.iter().position(|migration| migration.name().version().to_string() == "202611140000000000").unwrap();
    assert!(conn.applied_migrations().unwrap().is_empty());
    conn.run_migrations(&migrations[..target]).unwrap();
    conn.batch_execute("INSERT INTO wireguard_tunnels(id,node_id_peer1,node_id_peer2,endpoint_ipv6) VALUES(1,1,2,0); INSERT INTO l2tpv2_tunnels VALUES(1,1,2,'a','b',1701,1702,'10.0.0.1','10.0.0.2','secret',1400,NULL),(3,1,2,'a','b',1701,1702,'10.0.0.1','10.0.0.2','secret',1400,NULL); INSERT INTO l2tpv3_tunnels VALUES(1,'static',1,2,'a','b',1,2,1,2,'0123456789abcdef','fedcba9876543210','pure',NULL,1500),(3,'static',1,2,'a','b',1,2,1,2,'0123456789abcdef','fedcba9876543210','pure',NULL,1500),(4,'static',1,2,'a','b',1,2,1,2,'0123456789abcdef','fedcba9876543210','pure',NULL,1500); INSERT INTO application_kv VALUES('l2tp_active/1','true'),('management_id/l2tp','20'),('management_id/l2tpv2','30'),('administrator_result/historical',json_object('fingerprint','f','result','old')); INSERT INTO node_control_identities(node_id,peer_id,signing_key,encryption_key) VALUES(1,'a','a','a'),(2,'b','b','b');").unwrap();
    conn.run_migrations(&migrations[target..=target]).unwrap();
    conn.batch_execute("CREATE TEMP TABLE verify_global(ok INTEGER NOT NULL CHECK(ok=1)); INSERT INTO verify_global SELECT count(*)=1 FROM wireguard_tunnels WHERE id=1; INSERT INTO verify_global SELECT count(*)=2 FROM l2tpv2_tunnels WHERE id IN (3,31); INSERT INTO verify_global SELECT count(*)=3 FROM l2tpv3_tunnels WHERE id IN (4,32,33); INSERT INTO verify_global SELECT count(*)=1 FROM application_kv WHERE key='l2tp_active/32' AND value='true'; INSERT INTO verify_global SELECT count(*)=1 FROM application_kv WHERE key='administrator_result/historical' AND json_extract(value,'$.result')='old'; INSERT INTO verify_global SELECT count(*)=2 FROM node_control_identities WHERE topology_revision=1;").unwrap();
    assert_eq!(next_management_id(&mut conn, "tunnel").unwrap(), 34);
    assert!(conn.batch_execute("INSERT INTO l2tpv2_tunnels SELECT 1,node_id_peer1,node_id_peer2,endpoint_peer1,endpoint_peer2,udp_port_peer1,udp_port_peer2,address_peer1,address_peer2,secret,mtu,wireguard_tunnel_id FROM l2tpv2_tunnels WHERE id=3;").is_err());
    assert!(conn.batch_execute("UPDATE l2tpv3_tunnels SET id=3 WHERE id=4;").is_err());
    assert!(conn.revert_last_migration(MIGRATIONS).is_err());
    conn.batch_execute("INSERT INTO l2tpv2_tunnels SELECT 34,node_id_peer1,node_id_peer2,endpoint_peer1,endpoint_peer2,udp_port_peer1,udp_port_peer2,address_peer1,address_peer2,secret,mtu,wireguard_tunnel_id FROM l2tpv2_tunnels WHERE id=3; DELETE FROM l2tpv2_tunnels WHERE id=34;").unwrap();
    conn.batch_execute("UPDATE l2tpv2_tunnels SET wireguard_tunnel_id=1 WHERE id=3; INSERT INTO verify_global SELECT count(*)=1 FROM tunnel_dependencies WHERE child_id=3 AND parent_id=1; UPDATE l2tpv2_tunnels SET wireguard_tunnel_id=99 WHERE id=3; INSERT INTO verify_global SELECT count(*)=1 FROM tunnel_dependencies WHERE child_id=3 AND parent_id=99; UPDATE l2tpv2_tunnels SET wireguard_tunnel_id=NULL WHERE id=3; INSERT INTO verify_global SELECT count(*)=0 FROM tunnel_dependencies WHERE child_id=3;").unwrap();
    assert_eq!(next_management_id(&mut conn, "tunnel").unwrap(), 35);
}

#[test]
fn global_tunnel_id_migration_rejects_invalid_counter_and_overflow_atomically() {
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    let mut migrations = <EmbeddedMigrations as MigrationSource<diesel::sqlite::Sqlite>>::migrations(&MIGRATIONS).unwrap();
    migrations.sort_by(|a, b| a.name().version().cmp(&b.name().version()));
    let target = migrations.iter().position(|migration| migration.name().version().to_string() == "202611140000000000").unwrap();
    assert!(conn.applied_migrations().unwrap().is_empty());
    conn.run_migrations(&migrations[..target]).unwrap();
    conn.batch_execute("INSERT INTO wireguard_tunnels(id,node_id_peer1,node_id_peer2,endpoint_ipv6) VALUES(1,1,2,0); INSERT INTO l2tpv2_tunnels VALUES(1,1,2,'a','b',1701,1702,'10.0.0.1','10.0.0.2','secret',1400,NULL); INSERT INTO application_kv VALUES('management_id/l2tp','\"invalid\"');").unwrap();
    assert!(conn.run_migrations(&migrations[target..=target]).is_err());
    conn.batch_execute("UPDATE application_kv SET value='2147483647' WHERE key='management_id/l2tp';").unwrap();
    assert!(conn.run_migrations(&migrations[target..=target]).is_err());
    conn.batch_execute("CREATE TEMP TABLE verify_rollback(ok INTEGER NOT NULL CHECK(ok=1)); INSERT INTO verify_rollback SELECT count(*)=1 FROM l2tpv2_tunnels WHERE id=1; INSERT INTO verify_rollback SELECT count(*)=1 FROM wireguard_tunnels WHERE id=1;").unwrap();
    conn.batch_execute("UPDATE application_kv SET value='10' WHERE key='management_id/l2tp';").unwrap();
    conn.run_migrations(&migrations[target..=target]).unwrap();
    assert_eq!(next_management_id(&mut conn, "tunnel").unwrap(), 12);
}

#[test]
fn migration_rejects_unknown_schema_before_pending_changes() {
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    let mut migrations = <EmbeddedMigrations as MigrationSource<diesel::sqlite::Sqlite>>::migrations(&MIGRATIONS).unwrap();
    migrations.sort_by(|a, b| a.name().version().cmp(&b.name().version()));
    let target = migrations.iter().position(|migration| migration.name().version().to_string() == "202611110000000000").unwrap();
    assert!(conn.applied_migrations().unwrap().is_empty());
    conn.run_migrations(&migrations[..target]).unwrap();
    conn.batch_execute("INSERT INTO __diesel_schema_migrations(version) VALUES('99999999999999'); INSERT INTO l2tpv3_tunnels VALUES(1,'static',1,2,'a','b',1,2,1,2,'0123456789abcdef','fedcba9876543210','pure',NULL,1500);").unwrap();
    let before = conn.applied_migrations().unwrap();
    assert!(migrate(&mut conn, true).unwrap_err().contains("coordinated upgrade required"));
    assert_eq!(conn.applied_migrations().unwrap(), before);
    // The pending cookie trigger must not have been installed, and data remains intact.
    conn.batch_execute("UPDATE l2tpv3_tunnels SET cookie_peer1='0123456789abcdef'||char(0)||'x' WHERE id=1; CREATE TEMP TABLE data_check(ok INTEGER CHECK(ok=1)); INSERT INTO data_check SELECT count(*)=1 FROM l2tpv3_tunnels WHERE id=1 AND cookie_peer2='fedcba9876543210';").unwrap();
}

#[test]
fn binary_upgrade_is_atomic_and_retryable() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("controller.db");
    let mut conn = SqliteConnection::establish(database.to_str().unwrap()).unwrap();
    let mut migrations = <EmbeddedMigrations as MigrationSource<diesel::sqlite::Sqlite>>::migrations(&MIGRATIONS).unwrap();
    migrations.sort_by(|a, b| a.name().version().cmp(&b.name().version()));
    let target = migrations.iter().position(|migration| migration.name().version().to_string() == "202611100000000000").unwrap();
    assert!(conn.applied_migrations().unwrap().is_empty());
    conn.run_migrations(&migrations[..target]).unwrap();
    conn.batch_execute("INSERT INTO tunnel_intents VALUES(7,'manual',0); PRAGMA ignore_check_constraints=ON; INSERT INTO l2tpv3_tunnels VALUES(1,'static',1,2,'a','b',1701,1702,1,2,'invalid','fedcba9876543210','pure',NULL,1500); PRAGMA ignore_check_constraints=OFF;").unwrap();
    let before = conn.applied_migrations().unwrap();
    assert!(migrate(&mut conn, true).is_err());
    drop(conn);

    // Reopening models replacing/restarting the executable after a failed upgrade.
    let mut conn = SqliteConnection::establish(database.to_str().unwrap()).unwrap();
    assert_eq!(conn.applied_migrations().unwrap(), before);
    conn.batch_execute("CREATE TEMP TABLE upgrade_check(ok INTEGER CHECK(ok=1)); INSERT INTO upgrade_check SELECT count(*)=1 FROM sqlite_schema WHERE name='tunnel_intents' AND type='table'; INSERT INTO upgrade_check SELECT count(*)=1 FROM tunnel_intents WHERE tunnel_id=7 AND kind='manual'; INSERT INTO upgrade_check SELECT count(*)=1 FROM l2tpv3_tunnels WHERE id=1 AND cookie_peer1='invalid'; UPDATE l2tpv3_tunnels SET cookie_peer1='0123456789abcdef' WHERE id=1;").unwrap();
    migrate(&mut conn, true).unwrap();
    verify_schema(&mut conn).unwrap();
    conn.batch_execute("INSERT INTO upgrade_check SELECT count(*)=1 FROM tunnel_intents WHERE tunnel_id=7 AND kind='manual'; INSERT INTO upgrade_check SELECT count(*)=1 FROM l2tpv3_tunnels WHERE id=1 AND cookie_peer1='0123456789abcdef';").unwrap();
    let upgraded = conn.applied_migrations().unwrap();
    migrate(&mut conn, true).unwrap();
    assert_eq!(conn.applied_migrations().unwrap(), upgraded);
}

#[test]
fn l2tpv3_cookie_migration_validation_and_downgrade() {
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    let mut migrations = <EmbeddedMigrations as MigrationSource<diesel::sqlite::Sqlite>>::migrations(&MIGRATIONS).unwrap();
    migrations.sort_by(|a, b| a.name().version().cmp(&b.name().version()));
    let target = migrations.iter().position(|migration| migration.name().version().to_string() == "202611110000000000").unwrap();
    assert!(conn.applied_migrations().unwrap().is_empty());
    conn.run_migrations(&migrations[..target]).unwrap();
    let insert = "INSERT INTO l2tpv3_tunnels VALUES(1,'static',1,2,'a','b',1,2,1,2,'0123456789abcdef','fedcba9876543210','pure',NULL,1500)";
    conn.batch_execute(insert).unwrap();
    for column in ["cookie_peer1", "cookie_peer2"] {
        for value in ["'0123456789abcdef'||char(0)||'x'", "x'30313233343536373839616263646566'"] {
            // Bypass the old constraints to model malformed legacy databases of all types.
            conn.batch_execute("PRAGMA ignore_check_constraints=ON;").unwrap();
            conn.batch_execute(&format!("UPDATE l2tpv3_tunnels SET {column}={value} WHERE id=1;")).unwrap();
            conn.batch_execute("PRAGMA ignore_check_constraints=OFF;").unwrap();
            assert!(conn.run_migrations(&migrations[target..=target]).is_err());
            conn.batch_execute(&format!("CREATE TEMP TABLE data_check(ok INTEGER CHECK(ok=1)); INSERT INTO data_check SELECT CASE WHEN count(*)=1 AND {column} IS {value} THEN 1 ELSE 0 END FROM l2tpv3_tunnels; DROP TABLE data_check;")).unwrap();
            conn.batch_execute(&format!("UPDATE l2tpv3_tunnels SET {column}='0123456789abcdef' WHERE id=1;")).unwrap();
        }
    }
    conn.run_migrations(&migrations[target..=target]).unwrap();
    for column in ["cookie_peer1", "cookie_peer2"] {
        for value in ["'0123456789abcdef'||char(0)||'x'", "'0123456789abcde'||char(0)", "x'30313233343536373839616263646566'", "NULL", "'0123456789abcdeF'"] {
            assert!(conn.batch_execute(&format!("UPDATE l2tpv3_tunnels SET {column}={value} WHERE id=1;")).is_err());
            assert!(conn.batch_execute(&format!("INSERT INTO l2tpv3_tunnels SELECT 2,construction,node_id_peer1,node_id_peer2,endpoint_peer1,endpoint_peer2,udp_port_peer1,udp_port_peer2,session_id_peer1,session_id_peer2,{}, {},security_mode,wireguard_tunnel_id,mtu FROM l2tpv3_tunnels WHERE id=1;", if column == "cookie_peer1" { value } else { "cookie_peer1" }, if column == "cookie_peer2" { value } else { "cookie_peer2" })).is_err());
        }
    }
    conn.batch_execute("UPDATE l2tpv3_tunnels SET cookie_peer2='fedcba9876543210' WHERE id=1; INSERT INTO l2tpv3_tunnels SELECT 2,construction,node_id_peer1,node_id_peer2,endpoint_peer1,endpoint_peer2,udp_port_peer1,udp_port_peer2,session_id_peer1,session_id_peer2,cookie_peer1,cookie_peer2,security_mode,wireguard_tunnel_id,mtu FROM l2tpv3_tunnels WHERE id=1;").unwrap();
    conn.revert_last_migration(MIGRATIONS).unwrap();
    conn.batch_execute("UPDATE l2tpv3_tunnels SET cookie_peer1='0123456789abcdef'||char(0)||'x' WHERE id=1; CREATE TEMP TABLE downgrade_check(ok INTEGER CHECK(ok=1)); INSERT INTO downgrade_check SELECT count(*)=2 FROM l2tpv3_tunnels;").unwrap();
}

#[test]
fn tunnel_intent_kv_preserves_owners_and_conflicts() {
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    let mut migrations = <EmbeddedMigrations as MigrationSource<diesel::sqlite::Sqlite>>::migrations(&MIGRATIONS).unwrap();
    migrations.sort_by(|a, b| a.name().version().cmp(&b.name().version()));
    let target = migrations.iter().position(|migration| migration.name().version().to_string() == "202611100000000000").unwrap();
    assert!(conn.applied_migrations().unwrap().is_empty());
    conn.run_migrations(&migrations[..target]).unwrap();
    conn.batch_execute("INSERT INTO tunnel_intents VALUES(1,'mesh',7),(1,'manual',0),(10,'legacy',-3);").unwrap();
    conn.run_migrations(&migrations[target..=target]).unwrap();
    assert!(conn.batch_execute("INSERT INTO tunnel_intents VALUES(1,'mesh',7);").is_err());
    conn.batch_execute("INSERT OR IGNORE INTO tunnel_intents VALUES(1,'mesh',7); INSERT INTO tunnel_intents VALUES(1,'legacy',0);").unwrap();
    assert!(conn.batch_execute("INSERT INTO tunnel_intents VALUES(1,'legacy',NULL);").is_err());
    assert!(conn.batch_execute("INSERT INTO application_kv VALUES('tunnel_intent/1/mesh/8','[2,\"mesh\",8]');").is_err());
    assert!(conn.batch_execute("UPDATE application_kv SET value='[2,\"mesh\",7]' WHERE key='tunnel_intent/1/mesh/7';").is_err());
    assert!(conn.batch_execute("INSERT INTO tunnel_intents VALUES(1,'invalid',0);").is_err());
    conn.batch_execute("DELETE FROM tunnel_intents WHERE tunnel_id=1 AND kind='manual';").unwrap();
    conn.revert_last_migration(MIGRATIONS).unwrap();
    conn.batch_execute("CREATE TEMP TABLE intent_check(ok INTEGER CHECK(ok=1)); INSERT INTO intent_check SELECT CASE WHEN count(*)=3 THEN 1 ELSE 0 END FROM tunnel_intents; INSERT INTO intent_check SELECT CASE WHEN count(*)=1 THEN 1 ELSE 0 END FROM tunnel_intents WHERE tunnel_id=10 AND kind='legacy' AND mesh_id=-3;").unwrap();
}

#[test]
fn enrollment_kv_migration_preserves_global_request_uniqueness() {
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    let mut migrations = <EmbeddedMigrations as MigrationSource<diesel::sqlite::Sqlite>>::migrations(&MIGRATIONS).unwrap();
    migrations.sort_by(|a, b| a.name().version().cmp(&b.name().version()));
    let target = migrations.iter().position(|migration| migration.name().version().to_string() == "202611090000000000").unwrap();
    assert!(conn.applied_migrations().unwrap().is_empty());
    conn.run_migrations(&migrations[..target]).unwrap();
    conn.batch_execute("INSERT INTO control_enrollment_results VALUES('peer/1','request','fingerprint','result'),('peer2','','f','r'),('peer3','','f','r');").unwrap();
    conn.run_migrations(&migrations[target..=target]).unwrap();
    assert!(conn.batch_execute("INSERT INTO application_kv VALUES('control_enrollment_result/other',json_object('request_id','request','fingerprint','f','result','r'));").is_err());
    conn.revert_last_migration(MIGRATIONS).unwrap();
    conn.batch_execute("CREATE TEMP TABLE enrollment_check(ok INTEGER CHECK(ok=1)); INSERT INTO enrollment_check SELECT CASE WHEN count(*)=1 THEN 1 ELSE 0 END FROM control_enrollment_results WHERE peer_id='peer/1' AND request_id='request' AND fingerprint='fingerprint' AND result='result';").unwrap();
}

#[test]
fn rejected_enrollment_receipts_are_removed_on_upgrade() {
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    let mut migrations = <EmbeddedMigrations as MigrationSource<diesel::sqlite::Sqlite>>::migrations(&MIGRATIONS).unwrap();
    migrations.sort_by(|a, b| a.name().version().cmp(&b.name().version()));
    let target = migrations.iter().position(|migration| migration.name().version().to_string() == "202611160000000000").unwrap();
    assert!(conn.applied_migrations().unwrap().is_empty());
    conn.run_migrations(&migrations[..target]).unwrap();
    conn.batch_execute("INSERT INTO application_kv VALUES ('control_enrollment_result/rejected',json_object('request_id','r','fingerprint','f','result','{\"Rejected\":\"no\"}')), ('control_enrollment_result/success',json_object('request_id','s','fingerprint','f','result','{\"Enrolled\":{\"node_id\":1}}')), ('control_enrollment_result/unknown',json_object('request_id','u','fingerprint','f','result','not-json')), ('other',json_object('result','{\"Rejected\":\"no\"}')); ").unwrap();
    conn.run_migrations(&migrations[target..=target]).unwrap();
    conn.batch_execute("CREATE TEMP TABLE receipt_check(ok INTEGER CHECK(ok=1)); INSERT INTO receipt_check SELECT count(*)=0 FROM application_kv WHERE key='control_enrollment_result/rejected'; INSERT INTO receipt_check SELECT count(*)=3 FROM application_kv WHERE key IN ('control_enrollment_result/success','control_enrollment_result/unknown','other');").unwrap();
    conn.revert_last_migration(MIGRATIONS).unwrap();
    conn.batch_execute("INSERT INTO receipt_check SELECT count(*)=3 FROM application_kv WHERE key IN ('control_enrollment_result/success','control_enrollment_result/unknown','other');").unwrap();
}

#[test]
fn enrollment_request_ids_become_peer_scoped_on_upgrade() {
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    let mut migrations = <EmbeddedMigrations as MigrationSource<diesel::sqlite::Sqlite>>::migrations(&MIGRATIONS).unwrap();
    migrations.sort_by(|a, b| a.name().version().cmp(&b.name().version()));
    let target = migrations.iter().position(|m| m.name().version().to_string() == "202611170000000000").unwrap();
    assert!(conn.applied_migrations().unwrap().is_empty());
    conn.run_migrations(&migrations[..target]).unwrap();
    conn.batch_execute("INSERT INTO application_kv VALUES('control_enrollment_result/one',json_object('request_id','same','fingerprint','f','result','r')); ").unwrap();
    conn.run_migrations(&migrations[target..=target]).unwrap();
    conn.batch_execute("INSERT INTO application_kv VALUES('control_enrollment_result/two',json_object('request_id','same','fingerprint','f','result','r')); ").unwrap();
    assert!(conn.revert_last_migration(MIGRATIONS).is_err());
    conn.batch_execute("DELETE FROM application_kv WHERE key='control_enrollment_result/two';").unwrap();
    conn.revert_last_migration(MIGRATIONS).unwrap();
    assert!(conn.batch_execute("INSERT INTO application_kv VALUES('control_enrollment_result/two',json_object('request_id','same','fingerprint','f','result','r')); ").is_err());
}

#[test]
fn answer_receipt_kv_round_trip_keeps_composite_keys() {
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    let mut migrations = <EmbeddedMigrations as MigrationSource<diesel::sqlite::Sqlite>>::migrations(&MIGRATIONS).unwrap();
    migrations.sort_by(|a, b| a.name().version().cmp(&b.name().version()));
    let target = migrations.iter().position(|migration| migration.name().version().to_string() == "202611080000000000").unwrap();
    assert!(conn.applied_migrations().unwrap().is_empty());
    conn.run_migrations(&migrations[..target]).unwrap();
    conn.batch_execute("INSERT INTO control_answer_results VALUES(1,'a/%_','fingerprint','accepted','2026-11-01 12:00:00'),(10,'a/%_','other','accepted','2026-11-01 12:00:00');").unwrap();
    conn.run_migrations(&migrations[target..=target]).unwrap();
    conn.batch_execute("DELETE FROM application_kv WHERE substr(key,1,length('control_answer_result/1/'))='control_answer_result/1/';").unwrap();
    conn.revert_last_migration(MIGRATIONS).unwrap();
    conn.batch_execute("CREATE TEMP TABLE answer_check(ok INTEGER CHECK(ok=1)); INSERT INTO answer_check SELECT CASE WHEN count(*)=1 THEN 1 ELSE 0 END FROM control_answer_results WHERE node_id=10 AND request_id='a/%_' AND fingerprint='other' AND expires_at='2026-11-01 12:00:00';").unwrap();
}

#[test]
fn wireguard_key_kv_migration_preserves_key_and_timestamp() {
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    let mut migrations = <EmbeddedMigrations as MigrationSource<diesel::sqlite::Sqlite>>::migrations(&MIGRATIONS).unwrap();
    migrations.sort_by(|a, b| a.name().version().cmp(&b.name().version()));
    let target = migrations.iter().position(|migration| migration.name().version().to_string() == "202611070000000000").unwrap();
    assert!(conn.applied_migrations().unwrap().is_empty());
    conn.run_migrations(&migrations[..target]).unwrap();
    conn.batch_execute("INSERT INTO wireguard_static_key VALUES(42,'public-key','2026-11-01 12:00:00');").unwrap();
    conn.run_migrations(&migrations[target..=target]).unwrap();
    assert_eq!(get_wireguard_pubkey(&mut conn, 42).unwrap(), "public-key");
    conn.revert_last_migration(MIGRATIONS).unwrap();
    conn.batch_execute("CREATE TEMP TABLE key_check(ok INTEGER CHECK(ok=1)); INSERT INTO key_check SELECT CASE WHEN count(*)=1 THEN 1 ELSE 0 END FROM wireguard_static_key WHERE node_id=42 AND public_key='public-key' AND created_at='2026-11-01 12:00:00';").unwrap();
}

#[test]
fn invite_receipt_kv_migration_round_trip() {
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    let mut migrations = <EmbeddedMigrations as MigrationSource<diesel::sqlite::Sqlite>>::migrations(&MIGRATIONS).unwrap();
    migrations.sort_by(|a, b| a.name().version().cmp(&b.name().version()));
    let target = migrations.iter().position(|migration| migration.name().version().to_string() == "202611060000000000").unwrap();
    assert!(conn.applied_migrations().unwrap().is_empty());
    conn.run_migrations(&migrations[..target]).unwrap();
    conn.batch_execute("INSERT INTO operator_invite_results VALUES('id/one','[null,null,null]','{\"Ok\":\"code\"}');").unwrap();
    conn.run_migrations(&migrations[target..=target]).unwrap();
    conn.batch_execute("CREATE TEMP TABLE check_receipt (ok INTEGER CHECK(ok=1)); INSERT INTO check_receipt SELECT CASE WHEN count(*)=1 THEN 1 ELSE 0 END FROM application_kv WHERE key='operator_invite_result/id/one' AND json_extract(value,'$.result')='{\"Ok\":\"code\"}';").unwrap();
    conn.revert_last_migration(MIGRATIONS).unwrap();
    conn.batch_execute("INSERT INTO check_receipt SELECT CASE WHEN count(*)=1 THEN 1 ELSE 0 END FROM operator_invite_results WHERE request_id='id/one' AND fingerprint='[null,null,null]' AND result='{\"Ok\":\"code\"}';").unwrap();
}

#[test]
fn administrator_receipt_kv_migration_preserves_retry() {
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    let mut migrations = <EmbeddedMigrations as MigrationSource<diesel::sqlite::Sqlite>>::migrations(&MIGRATIONS).unwrap();
    migrations.sort_by(|a, b| a.name().version().cmp(&b.name().version()));
    let target = migrations.iter().position(|migration| migration.name().version().to_string() == "202611050000000000").unwrap();
    assert!(conn.applied_migrations().unwrap().is_empty());
    conn.run_migrations(&migrations[..target]).unwrap();
    conn.batch_execute("INSERT INTO administrator_results VALUES('id/one','fingerprint','{\"Ok\":null}');").unwrap();
    conn.run_migrations(&migrations[target..=target]).unwrap();
    assert_eq!(crate::admin::serving_receipt(&mut conn, "id/one", "fingerprint").unwrap(), Some(Ok(None)));
    assert_eq!(crate::admin::serving_receipt(&mut conn, "id/one", "other").unwrap(), Some(Err("idempotency key conflict".into())));
    conn.revert_last_migration(MIGRATIONS).unwrap();
    conn.batch_execute("CREATE TEMP TABLE verify_receipt (ok INTEGER CHECK(ok = 1)); INSERT INTO verify_receipt SELECT CASE WHEN count(*)=1 THEN 1 ELSE 0 END FROM administrator_results WHERE request_id='id/one' AND fingerprint='fingerprint' AND result='{\"Ok\":null}';").unwrap();
}

#[test]
fn management_kv_preserves_deleted_id_and_downgrade() {
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    let mut migrations = <EmbeddedMigrations as MigrationSource<diesel::sqlite::Sqlite>>::migrations(&MIGRATIONS).unwrap();
    migrations.sort_by(|a, b| a.name().version().cmp(&b.name().version()));
    let target = migrations.iter().position(|migration| migration.name().version().to_string() == "202611040000000000").unwrap();
    assert!(conn.applied_migrations().unwrap().is_empty());
    conn.run_migrations(&migrations[..target]).unwrap();
    conn.batch_execute("INSERT INTO nodes(id,name,auth_key) VALUES(42,'deleted','key'); DELETE FROM nodes WHERE id=42;").unwrap();
    conn.run_migrations(&migrations[target..=target]).unwrap();
    assert_eq!(next_management_id(&mut conn, "node").unwrap(), 43);
    conn.batch_execute("INSERT INTO nodes(id,name,auth_key) VALUES(50,'new','key'); DELETE FROM nodes WHERE id=50;").unwrap();
    assert_eq!(next_management_id(&mut conn, "node").unwrap(), 51);
    conn.batch_execute("UPDATE application_kv SET value='\"invalid\"' WHERE key='management_id/node';").unwrap();
    assert!(conn.batch_execute("INSERT INTO nodes(id,name,auth_key) VALUES(51,'bad','key');").is_err());
    conn.batch_execute("UPDATE application_kv SET value='50' WHERE key='management_id/node';").unwrap();
    conn.revert_last_migration(MIGRATIONS).unwrap();
    conn.batch_execute("CREATE TEMP TABLE verify_management (ok INTEGER CHECK(ok = 1)); INSERT INTO verify_management SELECT CASE WHEN high_water=50 THEN 1 ELSE 0 END FROM management_ids WHERE kind='node';").unwrap();
}

#[test]
fn revocation_migration_round_trip_preserves_identity() {
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    let mut migrations = <EmbeddedMigrations as MigrationSource<diesel::sqlite::Sqlite>>::migrations(&MIGRATIONS).unwrap();
    migrations.sort_by(|a, b| a.name().version().cmp(&b.name().version()));
    let target = migrations.iter().position(|migration| migration.name().version().to_string() == "202611030000000000").unwrap();
    assert!(conn.applied_migrations().unwrap().is_empty());
    conn.run_migrations(&migrations[..target]).unwrap();
    conn.batch_execute("INSERT INTO node_revocations VALUES ('peer/α', 17, '2026-11-01 12:00:00');").unwrap();
    conn.run_migrations(&migrations[target..=target]).unwrap();
    assert!(identity_revoked(&mut conn, "peer/α").unwrap());
    assert!(!identity_revoked(&mut conn, "peer").unwrap());
    conn.revert_last_migration(MIGRATIONS).unwrap();
    conn.batch_execute("CREATE TEMP TABLE verify_revocation (ok INTEGER CHECK(ok = 1)); INSERT INTO verify_revocation SELECT CASE WHEN count(*) = 1 THEN 1 ELSE 0 END FROM node_revocations WHERE peer_id = 'peer/α' AND node_id = 17 AND revoked_at = '2026-11-01 12:00:00';").unwrap();
}

#[test]
fn offline_node_deletion_revokes_identity_and_updates_only_surviving_peers() {
    use crate::admin::{Action, Mutation};
    use cat4igp_shared::control::{ControlResponse, EnrollmentRequest, EnrollmentResponse};

    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    migrate(&mut conn, true).unwrap();
    conn.batch_execute("INSERT INTO invites(code,max_uses) VALUES('invite',10);
        INSERT INTO nodes(id,name,auth_key) VALUES(1,'survivor-a','a');
        INSERT INTO node_control_identities(node_id,peer_id,signing_key,encryption_key) VALUES(1,'peer-a','a','a');
        INSERT INTO application_kv SELECT 'wireguard_key/' || id,json_object('public_key','CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=','created_at','2026-01-01') FROM nodes;").unwrap();
    let at = chrono::NaiveDate::from_ymd_opt(2026, 11, 1).unwrap().and_hms_opt(0, 0, 0).unwrap();
    let mut enrollment = EnrollmentCommand {
        allocation: prepare_enrollment_allocation(&mut conn, "invite").unwrap(),
        request: EnrollmentRequest {
            request_id: "enroll-isolated".into(), node_name: "isolated".into(), invitation_code: "invite".into(),
            client_peer_id: "isolated-peer".into(), client_signing_key: "signing".into(),
            client_encryption_key: "encryption".into(), wireguard_public_key: "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        },
        node_id: 2, auth_key: "isolated-auth".into(), applied_at: at,
        response: EnrollmentResponse {
            node_id: 2, topology_revision: 0, network_id: "network".into(),
            controller_signing_key: "controller".into(), controller_encryption_key: "controller-encryption".into(),
        },
    };
    assert!(matches!(apply_enrollment(&mut conn, &enrollment).unwrap().0, ControlResponse::Enrolled(_)));
    conn.batch_execute("INSERT INTO nodes(id,name,auth_key) VALUES(3,'survivor-b','b');
        INSERT INTO node_control_identities(node_id,peer_id,signing_key,encryption_key) VALUES(3,'peer-b','b','b');
        INSERT INTO application_kv VALUES('wireguard_key/3',json_object('public_key','CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=','created_at','2026-01-01'));
        INSERT INTO wireguard_tunnels(id,node_id_peer1,node_id_peer2,endpoint_ipv6,created_at,updated_at) VALUES
        (1,1,2,0,'2026-11-01 00:00:00','2026-11-01 00:00:00'),
        (2,1,3,0,'2026-11-01 00:00:00','2026-11-01 00:00:00'),
        (3,2,3,0,'2026-11-01 00:00:00','2026-11-01 00:00:00');
        INSERT INTO tunnel_intents(tunnel_id,kind,mesh_id) SELECT id,'manual',0 FROM wireguard_tunnels;").unwrap();
    let cached = topology_snapshot(&mut conn, 2, 0).unwrap();
    assert_eq!(cached.tunnels.len(), 2);
    let survivors = [1, 3].map(|id| {
        let revision = control_identity_for_node(&mut conn, id).unwrap().topology_revision;
        topology_snapshot(&mut conn, id, revision).unwrap()
    });
    let deletion = Mutation {
        request_id: "delete-isolated".into(), action: Action::DeleteNode { id: 2 },
        applied_at: at + chrono::Duration::hours(1),
    };

    // A failed durable tombstone must not partially delete authorization or topology.
    conn.batch_execute("CREATE TRIGGER fail_revocation BEFORE INSERT ON application_kv WHEN NEW.key='node_revocation/isolated-peer' BEGIN SELECT RAISE(ABORT,'disk failure'); END;").unwrap();
    assert!(crate::admin::apply(&mut conn, &deletion).is_err());
    assert!(!identity_revoked(&mut conn, "isolated-peer").unwrap());
    assert!(control_identity_for_peer(&mut conn, "isolated-peer").is_ok());
    assert_eq!(serde_json::to_value(topology_snapshot(&mut conn, 2, 0).unwrap()).unwrap(), serde_json::to_value(&cached).unwrap());
    conn.batch_execute("DROP TRIGGER fail_revocation;").unwrap();

    // No request or acknowledgement from the offline node participates in deletion.
    let result = crate::admin::apply(&mut conn, &deletion).unwrap().unwrap().unwrap();
    let receipt: serde_json::Value = serde_json::from_str(&result).unwrap();
    assert_eq!(receipt["affected_nodes"], serde_json::json!([1, 3]));
    assert_eq!(receipt["convergence"], "polling");
    assert_eq!(crate::admin::apply(&mut conn, &deletion).unwrap().unwrap(), Some(result));
    assert!(identity_revoked(&mut conn, "isolated-peer").unwrap());
    assert!(!identity_revoked(&mut conn, "peer-a").unwrap());
    assert!(matches!(control_identity_for_peer(&mut conn, "isolated-peer"), Err(diesel::result::Error::NotFound)));
    assert!(matches!(authenticate(&mut conn, "isolated-auth"), Err(diesel::result::Error::NotFound)));
    for previous in survivors {
        let revision = control_identity_for_node(&mut conn, previous.node_id).unwrap().topology_revision;
        let current = topology_snapshot(&mut conn, previous.node_id, revision).unwrap();
        assert_eq!(current.revision, previous.revision + 1);
        assert_eq!(current.tunnels.len(), 1);
        assert_eq!(current.tunnels[0].tunnel_id, 2);
        assert_ne!(current.tunnels[0].peer_node_id, 2);
    }
    // The old successful enrollment receipt cannot resurrect a deleted identity.
    for request_id in ["enroll-isolated", "new-request"] {
        enrollment.request.request_id = request_id.into();
        let (response, pushes) = apply_enrollment(&mut conn, &enrollment).unwrap();
        assert!(matches!(response, ControlResponse::Rejected(reason) if reason == "identity permanently revoked"));
        assert!(pushes.is_empty());
    }
    assert_eq!(get_invites(&mut conn).unwrap()[0].used_count, 1);
    assert_eq!(get_node_list(&mut conn).unwrap().len(), 2);
}

#[test]
fn enrolled_client_current_backup_restore_retains_enrollment_and_revocation() {
    use cat4igp_shared::control::{ControlResponse, EnrollmentRequest, EnrollmentResponse};
    use crate::admin::{Action, Mutation};

    let directory = tempfile::tempdir().unwrap();
    let live = directory.path().join("live.sqlite");
    let backup = directory.path().join("current.sqlite");
    let restored = directory.path().join("restored.sqlite");
    let mut conn = SqliteConnection::establish(live.to_str().unwrap()).unwrap();
    migrate(&mut conn, true).unwrap();
    conn.batch_execute("PRAGMA journal_mode=WAL; INSERT INTO invites(code,max_uses) VALUES('drill',2);").unwrap();
    let at = chrono::NaiveDate::from_ymd_opt(2026, 11, 1).unwrap().and_hms_opt(0, 0, 0).unwrap();
    let mut commands = Vec::new();
    let mut replies = Vec::new();
    for id in [1, 2] {
        let command = EnrollmentCommand {
            allocation: prepare_enrollment_allocation(&mut conn, "drill").unwrap(),
            request: EnrollmentRequest {
                request_id: format!("enroll-{id}"), node_name: format!("client-{id}"),
                invitation_code: "drill".into(), client_peer_id: format!("peer-{id}"),
                client_signing_key: format!("signing-{id}"), client_encryption_key: format!("encryption-{id}"),
                wireguard_public_key: "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            },
            node_id: id, auth_key: format!("auth-{id}"), applied_at: at,
            response: EnrollmentResponse {
                node_id: id, topology_revision: 0, network_id: "network".into(),
                controller_signing_key: "controller".into(), controller_encryption_key: "controller-encryption".into(),
            },
        };
        let reply = apply_enrollment(&mut conn, &command).unwrap().0;
        assert!(matches!(&reply, ControlResponse::Enrolled(response) if response.node_id == id));
        commands.push(command);
        replies.push(serde_json::to_value(reply).unwrap());
    }
    let deletion = Mutation {
        request_id: "revoke-client-2".into(), action: Action::DeleteNode { id: 2 },
        applied_at: at + chrono::Duration::hours(1),
    };
    assert!(crate::admin::apply(&mut conn, &deletion).unwrap().is_ok());
    let revision = control_identity_for_node(&mut conn, 1).unwrap().topology_revision;
    let topology = serde_json::to_value(topology_snapshot(&mut conn, 1, revision).unwrap()).unwrap();
    // VACUUM INTO includes committed WAL state; copying only the live main file does not.
    diesel::sql_query("VACUUM INTO ?")
        .bind::<diesel::sql_types::Text, _>(backup.to_str().unwrap())
        .execute(&mut conn).unwrap();
    drop(conn); // Fence the only writer before installing the matched current backup.
    std::fs::copy(&backup, &restored).unwrap();
    let mut conn = SqliteConnection::establish(restored.to_str().unwrap()).unwrap();
    migrate(&mut conn, false).unwrap();
    assert_eq!(get_node_list(&mut conn).unwrap().len(), 1);
    assert_eq!(get_invites(&mut conn).unwrap()[0].used_count, 2);
    assert_eq!(control_identity_for_peer(&mut conn, "peer-1").unwrap().node_id, 1);
    assert!(authenticate(&mut conn, "auth-1").is_ok());
    assert_eq!(serde_json::to_value(topology_snapshot(&mut conn, 1, revision).unwrap()).unwrap(), topology);
    let (reply, pushes) = apply_enrollment(&mut conn, &commands[0]).unwrap();
    assert_eq!(serde_json::to_value(reply).unwrap(), replies[0]);
    assert!(pushes.is_empty());
    assert!(identity_revoked(&mut conn, "peer-2").unwrap());
    assert!(matches!(authenticate(&mut conn, "auth-2"), Err(diesel::result::Error::NotFound)));
    assert!(matches!(control_identity_for_peer(&mut conn, "peer-2"), Err(diesel::result::Error::NotFound)));
    for request_id in ["enroll-2", "new-enrollment"] {
        commands[1].request.request_id = request_id.into();
        let (reply, pushes) = apply_enrollment(&mut conn, &commands[1]).unwrap();
        assert!(matches!(reply, ControlResponse::Rejected(reason) if reason == "identity permanently revoked"));
        assert!(pushes.is_empty());
    }
    assert_eq!(get_invites(&mut conn).unwrap()[0].used_count, 2);
}

#[test]
fn administrator_bootstrap_is_atomic_and_idempotent() {
    use argon2::{password_hash::SaltString, Argon2, PasswordHasher};
    use crate::admin::{Action, Mutation, Operation};

    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    migrate(&mut conn, true).unwrap();
    let password_hash = Argon2::default()
        .hash_password(b"test password", &SaltString::generate(&mut rand08::rngs::OsRng))
        .unwrap().to_string();
    let command = Mutation {
        request_id: "bootstrap".into(),
        applied_at: chrono::NaiveDate::from_ymd_opt(2026, 1, 1).unwrap().and_hms_opt(0, 0, 0).unwrap(),
        action: Action::Bootstrap { username: "admin".into(), password_hash: password_hash.clone() },
    };
    conn.batch_execute("CREATE TRIGGER fail_bootstrap BEFORE INSERT ON application_kv WHEN substr(NEW.key,1,21)='administrator_result/' BEGIN SELECT RAISE(ABORT,'failure'); END;").unwrap();
    assert!(crate::admin::apply(&mut conn, &command).is_err());
    assert_eq!(crate::admin::read(&mut conn, Operation::Account).unwrap(), serde_json::Value::Null);
    conn.batch_execute("DROP TRIGGER fail_bootstrap;").unwrap();
    let result = crate::admin::apply(&mut conn, &command).unwrap();
    assert!(result.is_ok());
    assert_eq!(crate::admin::apply(&mut conn, &command).unwrap(), result);
    assert_eq!(crate::admin::read(&mut conn, Operation::Account).unwrap(),
        serde_json::json!({"username":"admin", "password_hash":password_hash}));
    let duplicate = Mutation { request_id: "other".into(), ..command };
    assert_eq!(crate::admin::apply(&mut conn, &duplicate).unwrap(), Err("administrator already exists".into()));
}

#[test]
fn l2tp_provisioning_reverses_peers_and_cascades_with_underlay() {
    use crate::admin::{Action, Mutation};
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    migrate(&mut conn, true).unwrap();
    conn.batch_execute("INSERT INTO nodes(id,name,auth_key) VALUES(1,'a','a'),(2,'b','b'); INSERT INTO application_kv SELECT 'wireguard_key/' || id, json_object('public_key',auth_key,'created_at','2026-01-01') FROM nodes; INSERT INTO node_control_identities(node_id,peer_id,signing_key,encryption_key) VALUES(1,'a','a','a'),(2,'b','b','b');").unwrap();
    for node in [1, 2] {
        set_feature_support(&mut conn, node, cat4igp_shared::control::FeatureSupport { wireguard: true, l2tp_v2: true, l2tp_v3: true, ..Default::default() }).unwrap();
    }
    create_wireguard_tunnel(&mut conn, 1, 2, 1420, false).unwrap();
    let wg = get_wireguard_answers(&mut conn, 1).unwrap()[0].id;
    let command = |key: &str, action| Mutation { request_id: key.into(), action, applied_at: chrono::Utc::now().naive_utc() };
    let create = command("create-l2tp", Action::CreateL2tpTunnel { node_id_peer1: 2, node_id_peer2: 1, endpoint_peer1: String::new(), endpoint_peer2: String::new(), udp_port_peer1: 1701, udp_port_peer2: 1702, session_id_peer1: 11, session_id_peer2: 22, cookie_peer1: "0123456789abcdef".into(), cookie_peer2: "fedcba9876543210".into(), security_mode: "wireguard".into(), wireguard_tunnel_id: Some(wg), mtu: 1400 });
    assert!(crate::admin::apply(&mut conn, &create).unwrap().is_ok());
    let pair = crate::wireguard_ipv4::load(&mut conn, wg).unwrap().unwrap();
    let row = all_l2tp_rows(&mut conn).unwrap().remove(0);
    assert_eq!([row.endpoint_peer1, row.endpoint_peer2], [pair[1].to_string(), pair[0].to_string()]);
    let create_v2 = command("create-l2tpv2", Action::CreateL2tpV2Tunnel {
        node_id_peer1: 1, node_id_peer2: 2, endpoint_peer1: String::new(), endpoint_peer2: String::new(),
        udp_port_peer1: 1711, udp_port_peer2: 1712, address_peer1: String::new(), address_peer2: String::new(),
        secret: "private".into(), mtu: 1400, wireguard_tunnel_id: Some(wg),
    });
    assert!(crate::admin::apply(&mut conn, &create_v2).unwrap().is_ok());
    assert!(crate::admin::apply(&mut conn, &create_v2).unwrap().is_ok());
    let v2 = l2tp_v2_rows(&mut conn).unwrap();
    assert_eq!(v2.len(), 1);
    assert_eq!([&v2[0].endpoint_peer1, &v2[0].endpoint_peer2].map(|s| s.parse::<std::net::Ipv4Addr>().unwrap()), pair);
    let ppp = [&v2[0].address_peer1, &v2[0].address_peer2].map(|s| s.parse::<std::net::Ipv4Addr>().unwrap());
    assert_ne!(ppp[0], ppp[1]);
    assert!(ppp.iter().all(|ip| ip.is_link_local() && !pair.contains(ip)));
    let a = topology_snapshot(&mut conn, 1, 0).unwrap().l2tp_tunnels.remove(0);
    let b = topology_snapshot(&mut conn, 2, 0).unwrap().l2tp_tunnels.remove(0);
    assert_eq!(a.local_session_id, b.remote_session_id);
    assert_eq!(a.remote_cookie, b.local_cookie);
    assert!(crate::admin::apply(&mut conn, &command("delete-node", Action::DeleteNode { id: 2 })).unwrap().is_ok());
    assert!(topology_snapshot(&mut conn, 1, 0).unwrap().l2tp_tunnels.is_empty());
}

#[test]
fn l2tpv2_migration_preserves_existing_data_and_rolls_back() {
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    let mut migrations = <EmbeddedMigrations as MigrationSource<diesel::sqlite::Sqlite>>::migrations(&MIGRATIONS).unwrap();
    migrations.sort_by(|a, b| a.name().version().cmp(&b.name().version()));
    let target = migrations.iter().position(|migration| migration.name().version().to_string() == "202611120000000000").unwrap();
    assert!(conn.applied_migrations().unwrap().is_empty());
    conn.run_migrations(&migrations[..target]).unwrap();
    conn.batch_execute("INSERT INTO l2tpv3_tunnels VALUES(1,'static',1,2,'a','b',1,2,1,2,'0123456789abcdef','fedcba9876543210','pure',NULL,1500);").unwrap();
    conn.run_migrations(&migrations[target..=target]).unwrap();
    conn.batch_execute("INSERT INTO l2tpv2_tunnels VALUES(1,1,2,'192.0.2.1','192.0.2.2',1701,1702,'10.0.0.1','10.0.0.2','secret',1400);").unwrap();
    conn.revert_last_migration(MIGRATIONS).unwrap();
    conn.batch_execute("CREATE TEMP TABLE v3_check(ok INTEGER CHECK(ok=1)); INSERT INTO v3_check SELECT count(*) FROM l2tpv3_tunnels;").unwrap();
}

#[test]
fn l2tpv2_wireguard_migration_retains_rows_and_guards_downgrade() {
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    let mut migrations = <EmbeddedMigrations as MigrationSource<diesel::sqlite::Sqlite>>::migrations(&MIGRATIONS).unwrap();
    migrations.sort_by(|a, b| a.name().version().cmp(&b.name().version()));
    let target = migrations.iter().position(|migration| migration.name().version().to_string() == "202611130000000000").unwrap();
    assert!(conn.applied_migrations().unwrap().is_empty());
    conn.run_migrations(&migrations[..target]).unwrap();
    conn.batch_execute("INSERT INTO l2tpv2_tunnels VALUES(1,1,2,'192.0.2.1','192.0.2.2',1701,1702,'10.0.0.1','10.0.0.2','secret',1400);").unwrap();
    conn.run_migrations(&migrations[target..=target]).unwrap();
    let row = l2tp_v2_rows(&mut conn).unwrap().remove(0);
    assert_eq!((row.secret.as_str(), row.mtu, row.wireguard_tunnel_id), ("secret", 1400, None));
    conn.batch_execute("UPDATE l2tpv2_tunnels SET wireguard_tunnel_id=1, mtu=65000 WHERE id=1").unwrap();
    assert!(conn.revert_last_migration(MIGRATIONS).is_err());
    conn.batch_execute("UPDATE l2tpv2_tunnels SET wireguard_tunnel_id=NULL, mtu=1400 WHERE id=1").unwrap();
    conn.revert_last_migration(MIGRATIONS).unwrap();
    conn.batch_execute("CREATE TEMP TABLE retained(ok INTEGER CHECK(ok=1)); INSERT INTO retained SELECT count(*) FROM l2tpv2_tunnels WHERE secret='secret';").unwrap();
}

#[test]
fn l2tpv2_wireguard_validation_and_underlay_cascade() {
    use crate::admin::{Action, Mutation, Operation, IntentKind};
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    migrate(&mut conn, true).unwrap();
    conn.batch_execute("INSERT INTO nodes(id,name,auth_key) VALUES(1,'a','a'),(2,'b','b'),(3,'c','c'); INSERT INTO application_kv SELECT 'wireguard_key/' || id, json_object('public_key',auth_key,'created_at','2026-01-01') FROM nodes; INSERT INTO node_control_identities(node_id,peer_id,signing_key,encryption_key) VALUES(1,'a','a','a'),(2,'b','b','b'),(3,'c','c','c');").unwrap();
    for node in [1, 2] {
        set_feature_support(&mut conn, node, cat4igp_shared::control::FeatureSupport { wireguard: true, l2tp_v2: true, l2tp_v3: true, ..Default::default() }).unwrap();
    }
    create_wireguard_tunnel(&mut conn, 1, 2, 1420, false).unwrap();
    let wg = get_wireguard_answers(&mut conn, 1).unwrap()[0].id;
    conn.batch_execute("UPDATE wireguard_tunnels SET endpoint_peer1='198.51.100.1:51820' WHERE id=1").unwrap();
    let command = |key: &str, action| Mutation { request_id: key.into(), action, applied_at: chrono::Utc::now().naive_utc() };
    let create = |a: &str, b: &str, p: u16, mtu: i32, id: Option<i32>| Action::CreateL2tpV2Tunnel { node_id_peer1: 1, node_id_peer2: 2, endpoint_peer1: a.into(), endpoint_peer2: b.into(), udp_port_peer1: p, udp_port_peer2: p, address_peer1: "10.1.0.1".into(), address_peer2: "10.1.0.2".into(), secret: "private".into(), mtu, wireguard_tunnel_id: id };
    for (key, action) in [("outer", create("198.51.100.1", "10.9.0.2", 1701, 65000, Some(wg))), ("missing", create("10.9.0.1", "10.9.0.2", 1701, 65000, Some(wg + 100))), ("direct-mtu", create("10.9.0.1", "10.9.0.2", 1701, 1501, None)), ("large", create("10.9.0.1", "10.9.0.2", 1701, 65001, Some(wg)))] {
        assert!(crate::admin::apply(&mut conn, &command(key, action)).unwrap().is_err());
    }
    assert!(crate::admin::apply(&mut conn, &command("create", create("10.9.0.1", "10.9.0.2", 1701, 65000, Some(wg)))).unwrap().is_ok());
    let answer = AnswerCommand { node_id: 1, request_id: "outer-conflict".into(), answer: cat4igp_shared::control::TunnelAnswer { tunnel_id: wg, endpoint: Some("10.9.0.2:51820".into()), decline_type: None, refresh: None }, applied_at: chrono::Utc::now().naive_utc() };
    assert_eq!(apply_answer(&mut conn, &answer).unwrap(), AnswerOutcome::Rejected("invalid tunnel endpoint".into()));
    assert!(crate::admin::apply(&mut conn, &command("reuse", create("10.9.0.1", "10.9.0.3", 1703, 1400, Some(wg)))).unwrap().is_err());
    let v3 = Action::CreateL2tpTunnel { node_id_peer1: 1, node_id_peer2: 2, endpoint_peer1: "10.9.0.2".into(), endpoint_peer2: "10.9.0.3".into(), udp_port_peer1: 1703, udp_port_peer2: 1704, session_id_peer1: 11, session_id_peer2: 22, cookie_peer1: "0123456789abcdef".into(), cookie_peer2: "fedcba9876543210".into(), security_mode: "wireguard".into(), wireguard_tunnel_id: Some(wg), mtu: 1400 };
    assert!(crate::admin::apply(&mut conn, &command("v3-reuse", v3)).unwrap().is_err());
    let v3 = Action::CreateL2tpTunnel { node_id_peer1: 1, node_id_peer2: 2, endpoint_peer1: "10.10.0.1".into(), endpoint_peer2: "10.10.0.2".into(), udp_port_peer1: 1713, udp_port_peer2: 1714, session_id_peer1: 31, session_id_peer2: 32, cookie_peer1: "0123456789abcdef".into(), cookie_peer2: "fedcba9876543210".into(), security_mode: "wireguard".into(), wireguard_tunnel_id: Some(wg), mtu: 1400 };
    assert!(crate::admin::apply(&mut conn, &command("v3-create", v3)).unwrap().is_ok());
    let mut v3_answer = answer.clone();
    v3_answer.request_id = "v3-outer-conflict".into();
    v3_answer.answer.endpoint = Some("10.10.0.2:51820".into());
    assert_eq!(apply_answer(&mut conn, &v3_answer).unwrap(), AnswerOutcome::Rejected("invalid tunnel endpoint".into()));
    for node in [1, 2] { set_feature_support(&mut conn, node, cat4igp_shared::control::FeatureSupport { wireguard: true, refresh_dual_link: true, ..Default::default() }).unwrap(); }
    crate::refresh::set_mode(&mut conn, wg, cat4igp_shared::control::RefreshMode::DualLink).unwrap().unwrap();
    v3_answer.request_id = "v3-refresh-conflict".into();
    v3_answer.answer.endpoint = None;
    v3_answer.answer.refresh = Some(cat4igp_shared::control::RefreshAnswer { generation: 1, stage: cat4igp_shared::control::RefreshStage::Offer, offer: Some(cat4igp_shared::control::RefreshOffer { endpoint: "10.10.0.2:51820".into(), public_key: "invalid".into() }) });
    assert_eq!(apply_answer(&mut conn, &v3_answer).unwrap(), AnswerOutcome::Rejected("invalid tunnel endpoint".into()));
    let a = topology_snapshot(&mut conn, 1, 0).unwrap().l2tp_v2_tunnels.remove(0);
    let b = topology_snapshot(&mut conn, 2, 0).unwrap().l2tp_v2_tunnels.remove(0);
    assert_eq!(a.wireguard_tunnel_id, Some(wg));
    assert_eq!(a.local_endpoint, b.remote_endpoint);
    assert!(a.initiator && !b.initiator);
    assert!(crate::admin::read(&mut conn, Operation::Inventory).unwrap()["l2tp_v2_tunnels"][0].get("secret").is_none());
    assert!(crate::admin::apply(&mut conn, &command("remove", Action::RemoveTunnelIntent { tunnel_id: wg, kind: IntentKind::Manual })).unwrap().is_ok());
    assert!(topology_snapshot(&mut conn, 1, 0).unwrap().l2tp_v2_tunnels.is_empty());
}

#[test]
fn l2tpv2_provisioning_validation_snapshots_and_cascade() {
    use crate::admin::{Action, Mutation, Operation};
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    migrate(&mut conn, true).unwrap();
    conn.batch_execute("INSERT INTO nodes(id,name,auth_key) VALUES(1,'a','a'),(2,'b','b'),(3,'c','c'); INSERT INTO node_control_identities(node_id,peer_id,signing_key,encryption_key) VALUES(1,'a','a','a'),(2,'b','b','b'),(3,'c','c','c');").unwrap();
    let command = |key: &str, action| Mutation { request_id: key.into(), action, applied_at: chrono::Utc::now().naive_utc() };
    let create = |secret: &str, mtu, endpoint: &str| Action::CreateL2tpV2Tunnel {
        node_id_peer1: 1, node_id_peer2: 2, endpoint_peer1: "192.0.2.1".into(), endpoint_peer2: endpoint.into(),
        udp_port_peer1: 1701, udp_port_peer2: 1702, address_peer1: "10.0.0.1".into(), address_peer2: "10.0.0.2".into(), secret: secret.into(), mtu, wireguard_tunnel_id: None,
    };
    assert!(crate::admin::apply(&mut conn, &command("unknown", create("secret", 1400, "192.0.2.2"))).unwrap().is_err());
    set_feature_support(&mut conn, 1, cat4igp_shared::control::FeatureSupport { l2tp_v2: true, ..Default::default() }).unwrap();
    set_feature_support(&mut conn, 2, cat4igp_shared::control::FeatureSupport::default()).unwrap();
    assert!(crate::admin::apply(&mut conn, &command("unsupported", create("secret", 1400, "192.0.2.2"))).unwrap().is_err());
    set_feature_support(&mut conn, 2, cat4igp_shared::control::FeatureSupport { l2tp_v2: true, ..Default::default() }).unwrap();
    for (i, (secret, mtu, endpoint)) in [("bad\nsecret", 1400, "192.0.2.2"), ("bad#secret", 1400, "192.0.2.2"), ("ok", 1279, "192.0.2.2"), ("ok", 1400, "::1")].into_iter().enumerate() {
        assert!(crate::admin::apply(&mut conn, &command(&format!("invalid-{i}"), create(secret, mtu, endpoint))).unwrap().is_err());
    }
    let action = command("v2-create", create("secret", 1400, "192.0.2.2"));
    assert!(crate::admin::apply(&mut conn, &action).unwrap().is_ok());
    assert!(crate::admin::apply(&mut conn, &action).unwrap().is_ok());
    assert!(crate::admin::apply(&mut conn, &command("duplicate-port", create("secret", 1400, "192.0.2.2"))).unwrap().is_err());
    let a = topology_snapshot(&mut conn, 1, 0).unwrap().l2tp_v2_tunnels.remove(0);
    let b = topology_snapshot(&mut conn, 2, 0).unwrap().l2tp_v2_tunnels.remove(0);
    assert!(a.initiator && !b.initiator);
    assert_eq!(a.local_endpoint, b.remote_endpoint);
    assert_eq!(a.local_port, b.remote_port);
    assert_eq!(a.local_address, b.remote_address);
    assert_eq!(a.secret, b.secret);
    assert!(topology_snapshot(&mut conn, 3, 0).unwrap().l2tp_v2_tunnels.is_empty());
    let inventory = crate::admin::read(&mut conn, Operation::Inventory).unwrap();
    assert!(inventory["l2tp_v2_tunnels"][0].get("secret").is_none());
    assert!(crate::admin::apply(&mut conn, &command("v2-delete", Action::DeleteL2tpV2Tunnel { id: a.tunnel_id })).unwrap().is_ok());
    assert!(topology_snapshot(&mut conn, 1, 0).unwrap().l2tp_v2_tunnels.is_empty());
    assert!(crate::admin::apply(&mut conn, &command("v2-recreate", create("secret", 1400, "192.0.2.2"))).unwrap().is_ok());
    let next = topology_snapshot(&mut conn, 1, 0).unwrap().l2tp_v2_tunnels[0].tunnel_id;
    assert!(next > a.tunnel_id);
    assert!(crate::admin::apply(&mut conn, &command("delete-v2-node", Action::DeleteNode { id: 2 })).unwrap().is_ok());
    assert!(topology_snapshot(&mut conn, 1, 0).unwrap().l2tp_v2_tunnels.is_empty());
}

#[test]
fn mesh_family_migration_backfills_missing_ipv6() {
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    let mut migrations = <EmbeddedMigrations as MigrationSource<diesel::sqlite::Sqlite>>::migrations(&MIGRATIONS).unwrap();
    migrations.sort_by_key(|m| m.name().version().as_owned());
    let target = migrations.iter().position(|m| m.name().version().to_string() == "202611280000000000").unwrap();
    assert!(conn.applied_migrations().unwrap().is_empty());
    conn.run_migrations(&migrations[..target]).unwrap();
    conn.batch_execute("INSERT INTO nodes(id,name,auth_key) VALUES(1,'a','a'),(2,'b','b'),(3,'c','c'),(4,'d','d');
        INSERT INTO node_control_identities(node_id,peer_id,signing_key,encryption_key,topology_revision) SELECT id,name,auth_key,auth_key,7 FROM nodes;
        INSERT INTO mesh_groups(id,name,auto_wireguard,auto_wireguard_mtu,created_at) VALUES(1,'a',1,1420,CURRENT_TIMESTAMP),(2,'b',1,1380,CURRENT_TIMESTAMP),(3,'disabled',0,0,CURRENT_TIMESTAMP);
        INSERT INTO mesh_group_memberships(mesh_group_id,node_id,created_at) VALUES(1,1,CURRENT_TIMESTAMP),(1,2,CURRENT_TIMESTAMP),(1,3,CURRENT_TIMESTAMP),(2,1,CURRENT_TIMESTAMP),(2,2,CURRENT_TIMESTAMP),(3,1,CURRENT_TIMESTAMP),(3,4,CURRENT_TIMESTAMP);
        INSERT INTO wireguard_tunnels(id,node_id_peer1,node_id_peer2,endpoint_ipv6,mtu) VALUES(1,1,2,0,1420),(2,3,1,1,1400);
        INSERT INTO tunnel_intents VALUES(2,'manual',0);
        UPDATE application_kv SET value='50' WHERE key='management_id/tunnel';").unwrap();
    let before = conn.applied_migrations().unwrap();
    conn.batch_execute("UPDATE node_control_identities SET topology_revision=9223372036854775807 WHERE node_id=2;").unwrap();
    assert!(migrate(&mut conn, true).is_err());
    assert_eq!(conn.applied_migrations().unwrap(), before);
    assert_eq!(next_management_id(&mut conn, "tunnel").unwrap(), 51);
    conn.batch_execute("UPDATE node_control_identities SET topology_revision=7 WHERE node_id=2;").unwrap();
    migrate(&mut conn, true).unwrap();
    assert_eq!(next_management_id(&mut conn, "tunnel").unwrap(), 53);
    conn.batch_execute("CREATE TEMP TABLE verify_backfill(ok INTEGER NOT NULL CHECK(ok=1));
        INSERT INTO verify_backfill SELECT count(*)=4 FROM wireguard_tunnels;
        INSERT INTO verify_backfill SELECT count(*)=1 FROM wireguard_tunnels WHERE id=51 AND node_id_peer1=1 AND node_id_peer2=2 AND endpoint_ipv6=1 AND mtu=1380;
        INSERT INTO verify_backfill SELECT count(*)=1 FROM wireguard_tunnels WHERE id=2 AND mtu=1400 AND node_id_peer1=3;
        INSERT INTO verify_backfill SELECT count(*)=2 FROM tunnel_intents WHERE tunnel_id=51 AND kind='mesh';
        INSERT INTO verify_backfill SELECT count(*)=2 FROM tunnel_intents WHERE tunnel_id=2;
        INSERT INTO verify_backfill SELECT count(*)=3 FROM node_control_identities WHERE node_id<=3 AND topology_revision=8;
        INSERT INTO verify_backfill SELECT count(*)=1 FROM node_control_identities WHERE node_id=4 AND topology_revision=7;").unwrap();
}

#[test]
fn mesh_family_limits_membership_and_enrollment_allocation() {
    use crate::admin::{Action, Mutation, Operation};
    for (family, expected) in [("ipv4", &[false][..]), ("ipv6", &[true][..]), ("both", &[false, true][..])] {
        let mut conn = SqliteConnection::establish(":memory:").unwrap();
        migrate(&mut conn, true).unwrap();
        conn.batch_execute("INSERT INTO nodes(id,name,auth_key) VALUES(1,'a','a'),(2,'b','b');
            INSERT INTO application_kv SELECT 'wireguard_key/' || id, json_object('public_key',auth_key,'created_at','2026-01-01') FROM nodes;
            INSERT INTO node_control_identities(node_id,peer_id,signing_key,encryption_key) VALUES(1,'a','a','a'),(2,'b','b','b');").unwrap();
        let at = chrono::Utc::now().naive_utc();
        let action = Action::CreateMesh { name: "test".into(), auto_wireguard: true, mtu: 1420,
            fec: false, faketcp: false, wireguard_family: Some(family.into()), auto_l2tp_v2: false, auto_l2tp_v3: true, auto_l2tp_v2_mtu: None, auto_l2tp_v3_mtu: None, dedicated_wireguard: false, topology: Default::default(), auto_openvpn: false, openvpn_family: None, openvpn_mtu: None };
        assert!(crate::admin::apply(&mut conn, &Mutation { request_id: "mesh".into(), applied_at: at, action }).unwrap().is_ok());
        join_mesh_at(&mut conn, 1, 1, None, at).unwrap();
        join_mesh_at(&mut conn, 2, 1, None, at).unwrap();
        let inventory = crate::admin::read(&mut conn, Operation::Inventory).unwrap();
        assert_eq!(inventory["meshes"][0]["wireguard_family"], family);
        let mut families: Vec<_> = topology_snapshot(&mut conn, 1, 0).unwrap().tunnels.into_iter().map(|t| t.endpoint_ipv6).collect();
        families.sort();
        assert_eq!(families, expected);
        conn.batch_execute("INSERT INTO invites(code,override_join_mesh) VALUES('mesh-invite',1);").unwrap();
        let allocation = prepare_enrollment_allocation(&mut conn, "mesh-invite").unwrap();
        assert_eq!(allocation.tunnels.iter().map(|t| (t.1, t.3)).collect::<Vec<_>>(),
            [1, 2].into_iter().flat_map(|peer| expected.iter().map(move |&ipv6| (peer, ipv6))).collect::<Vec<_>>());
        let command = EnrollmentCommand {
            allocation, node_id: 3, auth_key: "auth-c".into(), applied_at: at,
            request: cat4igp_shared::control::EnrollmentRequest {
                request_id: "new-node".into(), node_name: "c".into(), invitation_code: "mesh-invite".into(),
                client_peer_id: "peer-c".into(), client_signing_key: "signing-c".into(),
                client_encryption_key: "encryption-c".into(), wireguard_public_key: "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            },
            response: cat4igp_shared::control::EnrollmentResponse {
                node_id: 3, topology_revision: 0, network_id: "network".into(),
                controller_signing_key: "controller".into(), controller_encryption_key: "controller-encryption".into(),
            },
        };
        assert!(matches!(apply_enrollment(&mut conn, &command).unwrap().0, cat4igp_shared::control::ControlResponse::Enrolled(_)));
        // Enrollment records the parent links while the new node's capabilities are pending.
        assert!(l2tp_rows(&mut conn).unwrap().is_empty());
        let features = cat4igp_shared::control::FeatureSupport { wireguard: true, l2tp_v3: true, ..Default::default() };
        for node in [1, 2, 3] { set_feature_support(&mut conn, node, features).unwrap(); }
        assert_eq!(crate::mesh_l2tp::reconcile(&mut conn, Some(3)).unwrap().len(), 3);
        assert_eq!(l2tp_rows(&mut conn).unwrap().len(), expected.len() * 2);
        for peer in [1, 2] {
            let mut families: Vec<_> = topology_snapshot(&mut conn, 3, 0).unwrap().tunnels.into_iter()
                .filter(|t| t.peer_node_id == peer).map(|t| t.endpoint_ipv6).collect();
            families.sort();
            assert_eq!(families, expected);
        }
    }
}

#[test]
fn bipartite_mesh_pairs_only_opposite_members_and_enrolls_into_invited_group() {
    use crate::admin::{Action, Mutation, Operation, apply, read};
    use cat4igp_shared::{control::{ClientReport, ControlResponse, EnrollmentRequest, EnrollmentResponse, FeatureSupport, OpenvpnFingerprint, OpenvpnListenerPorts, OpenvpnReachability, OpenvpnReachableAddress, OpenvpnSupport}, rest::operator::{MeshGroup, MeshTopology}};
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    migrate(&mut conn, true).unwrap();
    conn.batch_execute("INSERT INTO nodes(id,name,auth_key) VALUES(1,'one','one'),(2,'two','two'),(3,'three','three'),(4,'four','four');
        INSERT INTO application_kv SELECT 'wireguard_key/' || id, json_object('public_key',auth_key,'created_at','2026-01-01') FROM nodes;
        INSERT INTO node_control_identities(node_id,peer_id,signing_key,encryption_key) SELECT id,name,auth_key,auth_key FROM nodes;").unwrap();
    let at = chrono::Utc::now().naive_utc();
    let command = |request_id: &str, action| Mutation { request_id: request_id.into(), action, applied_at: at };
    let create = Action::CreateMesh {
        name: "restricted".into(), topology: MeshTopology::Bipartite, auto_openvpn: true, openvpn_family: None, openvpn_mtu: None, auto_wireguard: true, mtu: 1420,
        fec: false, faketcp: false, wireguard_family: None, auto_l2tp_v2: true, auto_l2tp_v3: true,
        auto_l2tp_v2_mtu: None, auto_l2tp_v3_mtu: None, dedicated_wireguard: false,
    };
    let full = create_mesh_group(&mut conn, "existing", true, 1420).unwrap();
    let result = apply(&mut conn, &command("create-ab", create)).unwrap().unwrap().unwrap();
    let mesh = serde_json::from_str::<serde_json::Value>(&result).unwrap()["mesh_id"].as_i64().unwrap() as i32;
    assert_eq!(mesh, full + 1);
    let add = |node_id, group| Action::AddMembership { mesh_id: mesh, node_id, group };
    assert!(apply(&mut conn, &command("missing-group", add(1, None))).unwrap().is_err());
    assert!(apply(&mut conn, &command("full-with-group", Action::AddMembership { mesh_id: full, node_id: 1, group: Some(MeshGroup::A) })).unwrap().is_err());
    let features = FeatureSupport { wireguard: true, l2tp_v2: true, l2tp_v3: true, ..Default::default() };
    let report = |node: u8, configured, ip: &str| ClientReport {
        features: FeatureSupport {
            openvpn: Some(OpenvpnSupport::Client { fingerprint: OpenvpnFingerprint([node; 32]) }),
            openvpn_reachability: Some(OpenvpnReachability {
                ipv4: Some(OpenvpnReachableAddress { ip: ip.parse().unwrap(), configured }), ipv6: None,
            }), ..features
        },
        client_version: Some("0.2.1-test".into()),
        openvpn_listener_ports: Some(OpenvpnListenerPorts { ipv4: vec![52000, 52001, 52004], ..Default::default() }),
    };
    for (node, configured, ip) in [(1, false, "93.184.216.1"), (2, false, "93.184.216.2"), (3, true, "192.0.2.3"), (4, true, "192.0.2.4")] {
        save_client_report(&mut conn, i32::from(node), &report(node, configured, ip)).unwrap();
    }
    for (key, node, group) in [("a1", 1, MeshGroup::A), ("a2", 2, MeshGroup::A), ("b3", 3, MeshGroup::B), ("b4", 4, MeshGroup::B)] {
        assert!(apply(&mut conn, &command(key, add(node, Some(group)))).unwrap().is_ok());
    }
    assert!(apply(&mut conn, &command("reassign", add(2, Some(MeshGroup::B)))).unwrap().is_err());
    let inventory = |conn: &mut SqliteConnection| read(conn, Operation::Inventory).unwrap();
    let before = inventory(&mut conn);
    assert_eq!(before["meshes"][0]["topology"], "full");
    assert_eq!(before["meshes"][1]["topology"], "bipartite");
    assert_eq!(before["memberships"].as_array().unwrap().iter().filter(|m| m["group"] == "a").count(), 2);
    assert!(apply(&mut conn, &command("repeat-a2", add(2, Some(MeshGroup::A)))).unwrap().is_ok());
    assert_eq!(inventory(&mut conn), before);
    let openvpn = before["openvpn_tunnels"].as_array().unwrap();
    assert_eq!(openvpn.len(), 4);
    for (offset, (listener, dialer)) in [(3, 1), (3, 2), (4, 1), (4, 2)].into_iter().enumerate() {
        let link = &openvpn[offset];
        assert_eq!(link["mesh_managed"], true);
        assert_eq!(link["listener_node_id"], listener);
        assert!(link["listener_address"].as_str().unwrap().parse::<std::net::Ipv4Addr>().unwrap().is_link_local());
        assert_eq!(link["dialer_node_id"], dialer);
        let port = if offset % 2 == 0 { 52000 } else { 52001 };
        assert_eq!(link["endpoint"], format!("192.0.2.{listener}:{port}"));
    }
    let managed = openvpn[0]["id"].as_i64().unwrap() as i32;
    assert!(apply(&mut conn, &command("delete-managed", Action::DeleteOpenvpnTunnel { id: managed })).unwrap().is_err());
    for (node, peers) in [(1, [3,4]), (2, [3,4]), (3, [1,2]), (4, [1,2])] {
        let snapshot = topology_snapshot(&mut conn, node, 0).unwrap();
        let edges: std::collections::BTreeSet<_> = snapshot.tunnels.iter().map(|t| (t.peer_node_id, t.endpoint_ipv6)).collect();
        assert_eq!(edges, peers.into_iter().flat_map(|p| [(p, false), (p, true)]).collect());
        assert_eq!((snapshot.l2tp_v2_tunnels.len(), snapshot.l2tp_tunnels.len()), (4, 4));
        for child in snapshot.l2tp_v2_tunnels.iter().map(|t| (t.wireguard_tunnel_id, t.local_endpoint.as_str()))
            .chain(snapshot.l2tp_tunnels.iter().map(|t| (t.wireguard_tunnel_id, t.local_endpoint.as_str()))) {
            let parent = snapshot.tunnels.iter().find(|t| Some(t.tunnel_id) == child.0).unwrap();
            assert_eq!(child.1.parse::<std::net::Ipv4Addr>().unwrap(), parent.local_address.unwrap());
        }
    }
    let invite = InviteCommand { request_id: "invite".into(), id: 1, code: "restricted-invite".into(), expires_at: None,
        max_uses: Some(1), join_mesh: Some(mesh), group: Some(MeshGroup::B), applied_at: at };
    let wrong_invite = InviteCommand { request_id: "no-group".into(), group: None, ..invite.clone() };
    assert!(apply_invite(&mut conn, &wrong_invite).unwrap().is_err());
    for (key, join_mesh) in [("unscoped-group", None), ("full-group", Some(full))] {
        assert!(apply_invite(&mut conn, &InviteCommand { request_id: key.into(), join_mesh, ..invite.clone() }).unwrap().is_err());
    }
    assert_eq!(apply_invite(&mut conn, &invite).unwrap(), Ok(invite.code.clone()));
    assert_eq!(apply_invite(&mut conn, &invite).unwrap(), Ok(invite.code.clone()));
    assert!(apply_invite(&mut conn, &InviteCommand { group: Some(MeshGroup::A), ..invite.clone() }).unwrap().is_err());
    assert_eq!(inventory(&mut conn)["invites"][0]["group"], "b");
    let allocation = prepare_enrollment_allocation(&mut conn, &invite.code).unwrap();
    assert_eq!(allocation.group.as_deref(), Some("b"));
    assert_eq!(allocation.tunnels.iter().map(|&(_, peer, _, ipv6)| (peer, ipv6)).collect::<Vec<_>>(), [(1,false), (1,true), (2,false), (2,true)]);
    let enrollment = EnrollmentCommand { allocation, node_id: 5, auth_key: "five".into(), applied_at: at,
        request: EnrollmentRequest { request_id: "new".into(), node_name: "five".into(), invitation_code: invite.code,
            client_peer_id: "five".into(), client_signing_key: "signing".into(), client_encryption_key: "encryption".into(),
            wireguard_public_key: "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into() },
        response: EnrollmentResponse { node_id: 5, topology_revision: 0, network_id: "network".into(),
            controller_signing_key: "controller".into(), controller_encryption_key: "controller-encryption".into() },
    };
    let mut forged = enrollment.clone();
    forged.request.client_peer_id = "forged".into();
    forged.allocation.group = Some("a".into());
    assert!(matches!(apply_enrollment(&mut conn, &forged).unwrap().0, ControlResponse::Rejected(_)));
    assert!(matches!(apply_enrollment(&mut conn, &enrollment).unwrap().0, ControlResponse::Enrolled(_)));
    assert!(matches!(apply_enrollment(&mut conn, &enrollment).unwrap().0, ControlResponse::Enrolled(_)));
    assert_eq!(get_invites(&mut conn).unwrap()[0].used_count, 1);
    assert!(inventory(&mut conn)["memberships"].as_array().unwrap().iter().any(|m| m["node_id"] == 5 && m["group"] == "b"));
    let edges: std::collections::BTreeSet<_> = topology_snapshot(&mut conn, 5, 0).unwrap().tunnels.iter().map(|t| (t.peer_node_id, t.endpoint_ipv6)).collect();
    assert_eq!(edges, [(1, false), (1, true), (2, false), (2, true)].into_iter().collect());
    assert!(topology_snapshot(&mut conn, 5, 0).unwrap().openvpn_tunnels.is_empty());
    let peer = libp2p::identity::Keypair::generate_ed25519();
    let controller = libp2p::identity::Keypair::generate_ed25519();
    let peer_id = peer.public().to_peer_id();
    diesel::sql_query("UPDATE node_control_identities SET peer_id=? WHERE node_id=5")
        .bind::<diesel::sql_types::Text, _>(peer_id.to_string()).execute(&mut conn).unwrap();
    let report_5 = report(5, true, "192.0.2.5");
    let receive = |conn: &mut SqliteConnection, report: &ClientReport| crate::control_response(conn, &peer_id, "", &controller, "network", cat4igp_shared::control::ControlRequest::Features(report.clone()));
    let (result, snapshots) = receive(&mut conn, &report_5);
    assert!(matches!(result, ControlResponse::Features(_)));
    assert_eq!(snapshots.into_iter().map(|s| s.node_id).collect::<Vec<_>>(), [1, 2, 5]);
    assert_eq!(topology_snapshot(&mut conn, 5, 0).unwrap().openvpn_tunnels.iter().map(|t| t.peer_node_id).collect::<std::collections::BTreeSet<_>>(), [1, 2].into_iter().collect());
    assert!(receive(&mut conn, &report_5).1.is_empty());
    let node = inventory(&mut conn)["nodes"].as_array().unwrap().iter().find(|n| n["id"] == 5).unwrap().clone();
    assert_eq!(node["client_version"], "0.2.1-test");
    assert_eq!(node["openvpn_listener_ports"]["ipv4"], serde_json::json!([52000, 52001, 52004]));
    assert!(node["features"].get("tcp_port_range").is_none());
    let initial = topology_snapshot(&mut conn, 5, 0).unwrap().openvpn_tunnels;
    let mut unavailable = report_5.clone();
    unavailable.openvpn_listener_ports.as_mut().unwrap().unavailable = vec![52000];
    assert_eq!(receive(&mut conn, &unavailable).1.into_iter().map(|s| s.node_id).collect::<Vec<_>>(), [1, 5]);
    let reallocated = topology_snapshot(&mut conn, 5, 0).unwrap().openvpn_tunnels;
    assert_eq!(reallocated[0].tunnel_id, initial[0].tunnel_id);
    assert!(matches!(reallocated[0].transport, cat4igp_shared::control::OpenvpnTransport::Listener { bind } if bind.port() == 52004));
    assert_eq!(reallocated[1], initial[1]);
    let mut rotated_5 = report_5.clone();
    rotated_5.features.openvpn = Some(OpenvpnSupport::Client { fingerprint: OpenvpnFingerprint([6; 32]) });
    rotated_5.features.openvpn_reachability = None;
    save_client_report(&mut conn, 5, &rotated_5).unwrap();
    assert_eq!(crate::mesh_openvpn::reconcile(&mut conn, Some(5), at).unwrap().into_iter().collect::<Vec<_>>(), [1, 2, 5]);
    let shifted = topology_snapshot(&mut conn, 5, 0).unwrap().openvpn_tunnels;
    assert_eq!(shifted.iter().map(|t| (t.tunnel_id, t.local_address)).collect::<Vec<_>>(), initial.iter().map(|t| (t.tunnel_id, t.local_address)).collect::<Vec<_>>());
    for node in [1, 2] {
        let mut report = feature_support(&mut conn, node).unwrap().unwrap();
        report.openvpn_reachability = None;
        set_feature_support(&mut conn, node, report).unwrap();
    }
    assert_eq!(crate::mesh_openvpn::reconcile(&mut conn, Some(5), at).unwrap().into_iter().collect::<Vec<_>>(), [1, 2, 5]);
    assert!(topology_snapshot(&mut conn, 5, 0).unwrap().openvpn_tunnels.is_empty());
    assert_eq!(inventory(&mut conn)["openvpn_tunnels"].as_array().unwrap().iter().filter(|t| t["pending_endpoint"] == true).count(), 2);
    assert!(receive(&mut conn, &report_5).1.iter().any(|s| s.node_id == 5));
    for link in topology_snapshot(&mut conn, 5, 0).unwrap().openvpn_tunnels {
        let opposite = topology_snapshot(&mut conn, link.peer_node_id, 0).unwrap().openvpn_tunnels;
        assert_eq!(opposite.iter().find(|t| t.tunnel_id == link.tunnel_id).unwrap().peer_fingerprint, OpenvpnFingerprint([5; 32]));
    }
    save_client_report(&mut conn, 1, &report(1, false, "93.184.216.1")).unwrap();
    save_client_report(&mut conn, 2, &report(2, false, "93.184.216.2")).unwrap();

    let manual = crate::openvpn::Link { listener_bind: "0.0.0.0:52009".parse().unwrap(), endpoint: "192.0.2.1:52009".parse().unwrap(),
        device: cat4igp_shared::control::OpenvpnDevice::Tun, listener_address: "198.19.0.0".parse().unwrap(), dialer_address: "198.19.0.1".parse().unwrap(),
        listener_fingerprint: OpenvpnFingerprint([1; 32]), dialer_fingerprint: OpenvpnFingerprint([3; 32]), mtu: 1500 };
    let manual_id = crate::openvpn::insert(&mut conn, 1, 3, &manual).unwrap();
    let auto_policy = |enabled| Action::UpdateMesh { id: full, name: None, mtu: None, dedicated_wireguard: None, fec: None, faketcp: None, auto_openvpn: Some(enabled), openvpn_family: None, openvpn_mtu: None,
        auto_wireguard: None, wireguard_family: None, auto_l2tp_v2: None, auto_l2tp_v3: None, auto_l2tp_v2_mtu: None, auto_l2tp_v3_mtu: None };

    // Another mesh may own a same-group link; the A/B mesh never claims it.
    for node in [1, 2, 3] { join_mesh_at(&mut conn, node, full, None, at).unwrap(); }
    assert!(apply(&mut conn, &command("enable-full-openvpn", auto_policy(true))).unwrap().is_ok());
    assert!(apply(&mut conn, &command("remove-ab-a1", Action::RemoveMembership { mesh_id: mesh, node_id: 1 })).unwrap().is_ok());
    let state = inventory(&mut conn);
    for tunnel in state["tunnels"].as_array().unwrap().iter().filter(|t| t["node_id_peer1"] == 1 || t["node_id_peer2"] == 1) {
        assert!(tunnel["intents"].as_array().unwrap().iter().all(|i| i["mesh_id"] == full));
    }
    let after = topology_snapshot(&mut conn, 1, 0).unwrap();
    assert_eq!(after.tunnels.len(), 4);
    assert!(after.openvpn_tunnels.iter().any(|t| t.tunnel_id == managed));
    assert!(apply(&mut conn, &command("disable-full-openvpn", auto_policy(false))).unwrap().is_ok());
    assert_eq!(topology_snapshot(&mut conn, 1, 0).unwrap().openvpn_tunnels.iter().map(|t| t.tunnel_id).collect::<Vec<_>>(), [manual_id]);
    assert!(apply(&mut conn, &command("delete-ab", Action::DeleteMesh { id: mesh })).unwrap().is_ok());
    assert_eq!(inventory(&mut conn)["openvpn_tunnels"].as_array().unwrap().len(), 1);
    assert!(after.l2tp_tunnels.is_empty() && after.l2tp_v2_tunnels.is_empty());
}

#[test]
fn mesh_openvpn_uses_family_specific_tcp_candidates_and_retries_failed_dialer() {
    use crate::admin::{Action, Mutation, Operation};
    use cat4igp_shared::control::{ClientReport, ControlRequest, ControlResponse, FeatureSupport, OpenvpnFingerprint, OpenvpnListenerPorts, OpenvpnSupport, OpenvpnTcpCandidate, OpenvpnTcpFailure};
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    migrate(&mut conn, true).unwrap();
    let identities = [libp2p::identity::Keypair::generate_ed25519(), libp2p::identity::Keypair::generate_ed25519()];
    let controller = libp2p::identity::Keypair::generate_ed25519();
    for (i, identity) in identities.iter().enumerate() {
        let node = i as i32 + 1;
        conn.batch_execute(&format!("INSERT INTO nodes(id,name,auth_key) VALUES({node},'node','auth{node}');")).unwrap();
        diesel::sql_query("INSERT INTO node_control_identities(node_id,peer_id,signing_key,encryption_key) VALUES(?,?,'test','test')")
            .bind::<diesel::sql_types::Integer, _>(node).bind::<diesel::sql_types::Text, _>(identity.public().to_peer_id().to_string()).execute(&mut conn).unwrap();
    }
    let mesh = create_mesh_group(&mut conn, "automatic", false, 0).unwrap();
    let join = |conn: &mut SqliteConnection, mesh_id| {
        for node_id in [1, 2] {
            let action = Action::AddMembership { mesh_id, node_id, group: None };
            crate::admin::apply(conn, &Mutation { request_id: format!("join-{mesh_id}-{node_id}"), action, applied_at: chrono::Utc::now().naive_utc() }).unwrap().unwrap();
        }
    };
    let change = |conn: &mut SqliteConnection, id, key: &str, family: &str, enabled| {
        let action = Action::UpdateMesh { id, name: None, mtu: None, dedicated_wireguard: None, fec: None, faketcp: None,
            auto_openvpn: enabled, openvpn_family: Some(family.into()), openvpn_mtu: None, auto_wireguard: None, wireguard_family: None,
            auto_l2tp_v2: None, auto_l2tp_v3: None, auto_l2tp_v2_mtu: None, auto_l2tp_v3_mtu: None };
        crate::admin::apply(conn, &Mutation { request_id: key.into(), action, applied_at: chrono::Utc::now().naive_utc() }).unwrap()
    };
    assert!(change(&mut conn, mesh, "disabled", "ipv4", None).is_err());
    assert!(change(&mut conn, mesh, "invalid-family", "invalid", Some(true)).is_err());
    change(&mut conn, mesh, "enable-v4", "ipv4", Some(true)).unwrap();
    join(&mut conn, mesh);
    let send = |conn: &mut SqliteConnection, side: usize, ports| {
        let request = ControlRequest::Features(ClientReport { features: FeatureSupport {
            openvpn: Some(OpenvpnSupport::Client { fingerprint: OpenvpnFingerprint([side as u8 + 1; 32]) }), ..Default::default()
        }, openvpn_listener_ports: Some(ports), ..Default::default() });
        let (response, snapshots) = crate::control_response(conn, &identities[side].public().to_peer_id(), "", &controller, "network", request);
        assert!(matches!(response, ControlResponse::Features(_)));
        snapshots
    };
    let mut listener = OpenvpnListenerPorts { ipv4: vec![52001, 52002, 52003], ipv6: vec![52006],
        tcp_ipv4: vec![
            OpenvpnTcpCandidate { local_port: 52001, endpoint: "10.0.0.1:443".parse().unwrap() },
            OpenvpnTcpCandidate { local_port: 52002, endpoint: "8.8.8.8:442".parse().unwrap() },
            OpenvpnTcpCandidate { local_port: 52003, endpoint: "8.8.8.8:443".parse().unwrap() },
        ], tcp_ipv6: vec![OpenvpnTcpCandidate { local_port: 52006, endpoint: "[2606:4700::1]:444".parse().unwrap() }], ..Default::default() };
    assert!(send(&mut conn, 0, listener.clone()).is_empty());
    assert_eq!(send(&mut conn, 1, OpenvpnListenerPorts::default()).len(), 2);
    let rows = |conn: &mut SqliteConnection| crate::admin::read(conn, Operation::Inventory).unwrap()["openvpn_tunnels"].as_array().unwrap().clone();
    let initial = rows(&mut conn);
    assert_eq!(initial.len(), 1);
    assert_eq!(initial[0]["listener_bind"], "0.0.0.0:52002");
    assert_eq!(initial[0]["endpoint"], "8.8.8.8:442");
    let failure = OpenvpnTcpFailure { tunnel_id: initial[0]["id"].as_i64().unwrap() as i32, endpoint: "8.8.8.8:442".parse().unwrap() };
    listener.failed_tcp_endpoints.push(failure);
    assert!(send(&mut conn, 0, listener.clone()).is_empty(), "listener cannot fail its own tunnel");
    assert_eq!(rows(&mut conn), initial);
    listener.failed_tcp_endpoints.clear();
    assert_eq!(send(&mut conn, 1, OpenvpnListenerPorts { failed_tcp_endpoints: vec![failure], ..Default::default() }).len(), 2);
    let retry = rows(&mut conn);
    assert_eq!(retry[0]["id"], initial[0]["id"]);
    assert_eq!(retry[0]["listener_address"], initial[0]["listener_address"]);
    assert_eq!(retry[0]["listener_bind"], "0.0.0.0:52003");
    assert_eq!(retry[0]["endpoint"], "8.8.8.8:443");
    change(&mut conn, mesh, "enable-both", "both", None).unwrap();
    let both = rows(&mut conn);
    assert_eq!(both.len(), 2);
    assert_eq!(both[1]["listener_bind"], "[::]:52006");
    assert_eq!(both[1]["endpoint"], "[2606:4700::1]:444");
    assert_ne!(both[0]["listener_address"], both[1]["listener_address"]);
    let owner = create_mesh_group(&mut conn, "other owner", false, 0).unwrap();
    change(&mut conn, owner, "other-v4", "ipv4", Some(true)).unwrap();
    join(&mut conn, owner);
    assert_eq!(rows(&mut conn), both);
    change(&mut conn, mesh, "only-v6", "ipv6", None).unwrap();
    assert_eq!(rows(&mut conn), both, "another owner still requires IPv4");
    let action = Action::DeleteMesh { id: owner };
    crate::admin::apply(&mut conn, &Mutation { request_id: "delete-owner".into(), action, applied_at: chrono::Utc::now().naive_utc() }).unwrap().unwrap();
    assert_eq!(rows(&mut conn), [both[1].clone()]);
    assert_eq!(both[1]["mtu"], 1500);
    let set_mtu = |conn: &mut SqliteConnection, id, request_id: &str, mtu, enable| {
        let mut action = serde_json::json!({"action":"update_mesh","id":id,"openvpn_mtu":mtu});
        if enable { action["auto_openvpn"] = true.into(); action["openvpn_family"] = "ipv6".into(); }
        crate::admin::apply(conn, &Mutation { request_id: request_id.into(), action: serde_json::from_value(action).unwrap(),
            applied_at: chrono::Utc::now().naive_utc() }).unwrap()
    };
    assert!(set_mtu(&mut conn, mesh, "too-large", 9001, false).is_err());
    assert!(set_mtu(&mut conn, mesh, "too-small", 1279, false).is_err());
    set_mtu(&mut conn, mesh, "jumbo", 9000, false).unwrap();
    let mut inherited = both[1].clone();
    inherited["mtu"] = 9000.into();
    assert_eq!(rows(&mut conn), [inherited.clone()]);
    for node in [1, 2] { assert_eq!(topology_snapshot(&mut conn, node, 0).unwrap().openvpn_tunnels[0].mtu, 9000); }
    let owner = create_mesh_group(&mut conn, "MTU owner", false, 0).unwrap();
    assert!(set_mtu(&mut conn, owner, "disabled-mtu", 2000, false).is_err());
    set_mtu(&mut conn, owner, "cap", 2000, true).unwrap();
    join(&mut conn, owner);
    let mut capped = inherited.clone();
    capped["mtu"] = 2000.into();
    assert_eq!(rows(&mut conn), [capped]);
    crate::admin::apply(&mut conn, &Mutation { request_id: "drop-mtu-owner".into(), action: Action::DeleteMesh { id: owner }, applied_at: chrono::Utc::now().naive_utc() }).unwrap().unwrap();
    assert_eq!(rows(&mut conn), [inherited]);
}

#[test]
fn mesh_mtu_updates_owned_tunnels_revisions_and_future_members() {
    use crate::admin::{Action, Mutation, Operation};
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    migrate(&mut conn, true).unwrap();
    conn.batch_execute("INSERT INTO nodes(id,name,auth_key) VALUES(1,'a','a'),(2,'b','b'),(3,'c','c'),(4,'d','d');
        INSERT INTO application_kv SELECT 'wireguard_key/' || id, json_object('public_key',auth_key,'created_at','2026-01-01') FROM nodes;
        INSERT INTO node_control_identities(node_id,peer_id,signing_key,encryption_key) VALUES(1,'a','a','a'),(2,'b','b','b'),(3,'c','c','c'),(4,'d','d','d');").unwrap();
    let at = chrono::NaiveDate::from_ymd_opt(2026, 10, 26).unwrap().and_hms_opt(12, 0, 0).unwrap();
    let command = |key: &str, action| Mutation { request_id: key.into(), action, applied_at: at };
    for id in 1..=2 {
        assert_eq!(create_mesh_group(&mut conn, &format!("mesh-{id}"), true, 1420).unwrap(), id);
        for node in [1, 2] {
            join_mesh_at(&mut conn, node, id, None, at - chrono::Duration::hours(1)).unwrap();
        }
    }
    let disabled = create_mesh_group(&mut conn, "no-auto", false, 0).unwrap();
    // A manual intent on a shared tunnel does not exclude it; manual-only tunnels stay unchanged.
    create_wireguard_tunnel(&mut conn, 1, 2, 1420, false).unwrap();
    create_wireguard_tunnel(&mut conn, 1, 3, 1420, false).unwrap();
    let before = crate::admin::read(&mut conn, Operation::Inventory).unwrap();
    let snapshots: Vec<_> = (1..=4).map(|id| serde_json::to_value(topology_snapshot(&mut conn, id, 0).unwrap()).unwrap()).collect();
    let revisions: Vec<_> = (1..=4).map(|id| control_identity_for_node(&mut conn, id).unwrap().topology_revision).collect();
    let update = command("mtu", Action::SetMeshMtu { id: 1, mtu: 1380 });
    conn.batch_execute("CREATE TRIGGER fail_mtu BEFORE INSERT ON application_kv WHEN substr(NEW.key,1,21)='administrator_result/' BEGIN SELECT RAISE(ABORT,'failure'); END;").unwrap();
    assert!(crate::admin::apply(&mut conn, &update).is_err());
    assert_eq!(crate::admin::read(&mut conn, Operation::Inventory).unwrap(), before);
    for id in 1..=4 {
        assert_eq!(serde_json::to_value(topology_snapshot(&mut conn, id, 0).unwrap()).unwrap(), snapshots[(id - 1) as usize]);
        assert_eq!(control_identity_for_node(&mut conn, id).unwrap().topology_revision, revisions[(id - 1) as usize]);
    }
    conn.batch_execute("DROP TRIGGER fail_mtu;").unwrap();
    let result = crate::admin::apply(&mut conn, &update).unwrap();
    let receipt: serde_json::Value = serde_json::from_str(result.as_ref().unwrap().as_ref().unwrap()).unwrap();
    assert_eq!(receipt["affected_nodes"], serde_json::json!([1, 2]));
    assert_eq!(crate::admin::apply(&mut conn, &update).unwrap(), result);
    assert!(crate::admin::apply(&mut conn, &command("same-mtu", Action::SetMeshMtu { id: 1, mtu: 1380 })).unwrap().is_ok());
    for id in 1..=4 {
        assert_eq!(control_identity_for_node(&mut conn, id).unwrap().topology_revision,
            revisions[(id - 1) as usize] + if id <= 2 { 1 } else { 0 });
    }
    let after = crate::admin::read(&mut conn, Operation::Inventory).unwrap();
    assert_eq!(after["meshes"][0]["mtu"], 1380);
    let snapshot = topology_snapshot(&mut conn, 2, 0).unwrap();
    assert_eq!(snapshot.tunnels.iter().filter(|t| t.mtu == 1380).count(), 2);
    assert_eq!(snapshot.tunnels.iter().filter(|t| t.mtu == 1420).count(), 2);
    for (index, (id, mtu)) in [(0, 1380), (999, 1380), (disabled, 1380), (1, 1279), (1, 9001)].into_iter().enumerate() {
        assert!(crate::admin::apply(&mut conn, &command(&format!("bad-{index}"), Action::SetMeshMtu { id, mtu })).unwrap().is_err());
        assert_eq!(crate::admin::read(&mut conn, Operation::Inventory).unwrap(), after);
    }
    assert_eq!(crate::admin::apply(&mut conn, &command("mtu", Action::SetMeshMtu { id: 1, mtu: 1400 })).unwrap(), Err("idempotency key conflict".into()));
    assert!(crate::admin::apply(&mut conn, &command("join-later", Action::AddMembership { mesh_id: 1, node_id: 4, group: None })).unwrap().is_ok());
    let future = topology_snapshot(&mut conn, 4, 0).unwrap();
    assert_eq!(future.tunnels.len(), 4);
    assert!(future.tunnels.iter().all(|t| t.mtu == 1380));
    let matching = snapshot.tunnels.iter().find(|t| t.mtu == 1380 && !t.endpoint_ipv6).unwrap().tunnel_id;
    assert!(crate::admin::apply(&mut conn, &command("reuse", Action::SetMeshMtu { id: 2, mtu: 1380 })).unwrap().is_ok());
    assert_eq!(crate::admin::apply(&mut conn, &update).unwrap(), result);
    let after = topology_snapshot(&mut conn, 2, 0).unwrap();
    assert_eq!(after.tunnels.iter().filter(|t| t.peer_node_id == 1).count(), 3);
    assert!(after.tunnels.iter().any(|t| t.tunnel_id == matching));
    conn.batch_execute("INSERT INTO application_kv VALUES('mesh_dedicated_wireguard/3','true'); UPDATE mesh_groups SET auto_wireguard=1,auto_wireguard_mtu=1380 WHERE id=3;").unwrap();
    join_mesh_at(&mut conn, 1, 3, None, at).unwrap();
    join_mesh_at(&mut conn, 2, 3, None, at).unwrap();
    let count = |conn: &mut SqliteConnection| topology_snapshot(conn, 2, 0).unwrap().tunnels.into_iter()
        .filter(|t| t.peer_node_id == 1 && !t.endpoint_ipv6 && t.mtu == 1380).count();
    assert_eq!(count(&mut conn), 2);
    create_manual_wireguard_at(&mut conn, 2, 1, 1380, false, false, at).unwrap();
    assert_eq!(count(&mut conn), 2);
    create_manual_wireguard_at(&mut conn, 2, 1, 1380, false, true, at).unwrap();
    assert_eq!(count(&mut conn), 3);
    assert!(crate::admin::apply(&mut conn, &command("dedicated-mtu", Action::SetMeshMtu { id: 3, mtu: 1420 })).unwrap().is_ok());
    assert_eq!(count(&mut conn), 2);
    assert_eq!(topology_snapshot(&mut conn, 2, 0).unwrap().tunnels.iter().filter(|t| t.peer_node_id == 1 && !t.endpoint_ipv6 && t.mtu == 1420).count(), 2);
}

#[test]
fn wireguard_live_reports_are_scoped_to_tunnel_members() {
    use cat4igp_shared::control::WireguardStats;
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    migrate(&mut conn, true).unwrap();
    conn.batch_execute("INSERT INTO nodes(id,name,auth_key) VALUES(1,'a','a'),(2,'b','b'),(3,'c','c');").unwrap();
    create_wireguard_tunnel(&mut conn, 1, 2, 1420, false).unwrap();
    conn.batch_execute("UPDATE wireguard_tunnels SET peer1_answered=1, peer2_answered=3 WHERE id=1").unwrap();
    let sample = WireguardStats { tunnel_id: 1, peer_endpoint: Some("192.0.2.10:51820".parse().unwrap()), local_bridge: false,
        last_handshake_ms: Some(123), rx_bytes: u64::MAX, tx_bytes: 10 };
    for node in [1, 3] { record_wireguard_stats(&mut conn, node, std::slice::from_ref(&sample)).unwrap(); }
    let data = crate::admin::read(&mut conn, crate::admin::Operation::Inventory).unwrap();
    let tunnel = &data["tunnels"][0];
    assert!(tunnel["endpoint_peer2"].is_null());
    assert_eq!(tunnel["peer1_answered"], "Answered");
    assert_eq!(tunnel["peer2_answered"], "RejectedNoIpStack");
    assert!(tunnel.get("live_peer2").is_none());
    assert_eq!(tunnel["live_peer1"]["peer_endpoint"], "192.0.2.10:51820");
    assert_eq!(tunnel["live_peer1"]["rx_bytes"], u64::MAX.to_string());
    assert_eq!(crate::schema::application_kv::table.find("wireguard_stats/1/3").count().get_result::<i64>(&mut conn).unwrap(), 0);
}

#[test]
fn mesh_edit_applies_final_wireguard_policy_atomically() {
    use crate::admin::{Action, Mutation, Operation};
    use cat4igp_shared::control::RefreshMode;
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    migrate(&mut conn, true).unwrap();
    conn.batch_execute("INSERT INTO nodes(id,name,auth_key) VALUES(1,'a','a'),(2,'b','b');
        INSERT INTO application_kv SELECT 'wireguard_key/' || id, json_object('public_key',auth_key,'created_at','2026-01-01') FROM nodes;
        INSERT INTO node_control_identities(node_id,peer_id,signing_key,encryption_key) VALUES(1,'a','a','a'),(2,'b','b','b');").unwrap();
    let at = chrono::Utc::now().naive_utc();
    create_mesh_group(&mut conn, "original", true, 1420).unwrap();
    create_wireguard_tunnel(&mut conn, 1, 2, 1420, false).unwrap();
    join_mesh_at(&mut conn, 1, 1, None, at).unwrap();
    join_mesh_at(&mut conn, 2, 1, None, at).unwrap();
    crate::refresh::set_mode(&mut conn, 1, RefreshMode::Proxy).unwrap().unwrap();
    let edit = |key: &str, mtu, dedicated_wireguard| Mutation {
        request_id: key.into(), applied_at: at,
        action: Action::UpdateMesh { id: 1, name: Some("edited".into()), mtu, dedicated_wireguard, fec: Some(true), faketcp: Some(true), auto_openvpn: None, openvpn_family: None, openvpn_mtu: None,
            auto_wireguard: None, wireguard_family: None, auto_l2tp_v2: None, auto_l2tp_v3: None, auto_l2tp_v2_mtu: None, auto_l2tp_v3_mtu: None },
    };
    let inventory = |conn: &mut SqliteConnection| crate::admin::read(conn, Operation::Inventory).unwrap();
    let original = inventory(&mut conn);
    assert!(crate::admin::apply(&mut conn, &edit("bad-mtu", Some(1279), Some(true))).unwrap().is_err());
    assert!(crate::admin::apply(&mut conn, &edit("proxy-conflict", None, None)).unwrap().is_err());
    assert_eq!(inventory(&mut conn), original);

    let revision = control_identity_for_node(&mut conn, 1).unwrap().topology_revision;
    let update = edit("edit", Some(1380), Some(true));
    conn.batch_execute("CREATE TRIGGER fail_edit BEFORE INSERT ON application_kv WHEN substr(NEW.key,1,21)='administrator_result/' BEGIN SELECT RAISE(ABORT,'failure'); END;").unwrap();
    assert!(crate::admin::apply(&mut conn, &update).is_err());
    assert_eq!(inventory(&mut conn), original);
    assert_eq!(control_identity_for_node(&mut conn, 1).unwrap().topology_revision, revision);
    conn.batch_execute("DROP TRIGGER fail_edit;").unwrap();

    let result = crate::admin::apply(&mut conn, &update).unwrap().unwrap();
    assert_eq!(crate::admin::apply(&mut conn, &update).unwrap(), Ok(result));
    assert_eq!(control_identity_for_node(&mut conn, 1).unwrap().topology_revision, revision + 1);
    let after = inventory(&mut conn);
    let mesh = &after["meshes"][0];
    assert_eq!(mesh["name"], "edited");
    assert_eq!(mesh["dedicated_wireguard"], true);
    let tunnels = topology_snapshot(&mut conn, 1, 0).unwrap().tunnels;
    assert_eq!(tunnels.len(), 3);
    let manual = tunnels.iter().find(|t| t.tunnel_id == 1).unwrap();
    assert_eq!((manual.mtu, manual.fec, manual.faketcp), (1420, false, false));
    assert_eq!(crate::refresh::load(&mut conn, 1).unwrap().mode, RefreshMode::Proxy);
    assert!(tunnels.iter().filter(|t| t.tunnel_id != 1).all(|t| (t.mtu, t.fec, t.faketcp) == (1380, true, true)));
}

#[test]
fn mesh_fec_policy_shared_tunnels_revisions_and_rollback() {
    use crate::admin::{Action, Mutation, Operation};
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    migrate(&mut conn, true).unwrap();
    conn.batch_execute("INSERT INTO nodes(id,name,auth_key) VALUES(1,'a','a'),(2,'b','b'),(3,'c','c');
        INSERT INTO application_kv SELECT 'wireguard_key/' || id, json_object('public_key',auth_key,'created_at','2026-01-01') FROM nodes;
        INSERT INTO node_control_identities(node_id,peer_id,signing_key,encryption_key) VALUES(1,'a','a','a'),(2,'b','b','b'),(3,'c','c','c');").unwrap();
    let at = chrono::Utc::now().naive_utc();
    let command = |key: &str, action| Mutation { request_id: key.into(), action, applied_at: at };
    for (id, fec) in [(1, false), (2, true)] {
        let create = command(&format!("create-{id}"), Action::CreateMesh {
            name: format!("mesh-{id}"), auto_wireguard: true, mtu: 1420, fec, faketcp: false,
            wireguard_family: None,
            auto_l2tp_v2: false, auto_l2tp_v3: false,
            auto_l2tp_v2_mtu: None, auto_l2tp_v3_mtu: None,
            dedicated_wireguard: false,
            topology: Default::default(),
            auto_openvpn: false,
            openvpn_family: None,
            openvpn_mtu: None,
        });
        assert!(crate::admin::apply(&mut conn, &create).unwrap().is_ok());
        for node_id in [1, 2] {
            assert!(crate::admin::apply(&mut conn, &command(&format!("join-{id}-{node_id}"),
                Action::AddMembership { mesh_id: id, node_id, group: None })).unwrap().is_ok());
        }
    }
    let snapshot = topology_snapshot(&mut conn, 1, 0).unwrap();
    assert_eq!(snapshot.tunnels.len(), 2);
    assert!(snapshot.tunnels.iter().all(|t| t.fec));
    assert!(snapshot.tunnels.iter().any(|t| t.endpoint_ipv6));
    assert!(snapshot.tunnels.iter().any(|t| !t.endpoint_ipv6));
    // Manual-only tunnels and explicit per-tunnel FEC are independent of mesh policy.
    create_wireguard_tunnel(&mut conn, 1, 3, 1420, false).unwrap();
    conn.batch_execute("UPDATE wireguard_tunnels SET fec=1 WHERE endpoint_ipv6=1;").unwrap();
    let disable = command("disable", Action::SetMeshFec { id: 2, fec: false });
    let before = crate::admin::read(&mut conn, Operation::Inventory).unwrap();
    let revision = control_identity_for_node(&mut conn, 1).unwrap().topology_revision;
    conn.batch_execute("CREATE TRIGGER fail_fec BEFORE INSERT ON application_kv WHEN substr(NEW.key,1,21)='administrator_result/' BEGIN SELECT RAISE(ABORT,'failure'); END;").unwrap();
    assert!(crate::admin::apply(&mut conn, &disable).is_err());
    assert_eq!(crate::admin::read(&mut conn, Operation::Inventory).unwrap(), before);
    assert_eq!(control_identity_for_node(&mut conn, 1).unwrap().topology_revision, revision);
    conn.batch_execute("DROP TRIGGER fail_fec;").unwrap();
    let result = crate::admin::apply(&mut conn, &disable).unwrap();
    let receipt: serde_json::Value = serde_json::from_str(result.as_ref().unwrap().as_ref().unwrap()).unwrap();
    assert_eq!(receipt["affected_nodes"], serde_json::json!([1, 2]));
    assert_eq!(crate::admin::apply(&mut conn, &disable).unwrap(), result);
    assert_eq!(control_identity_for_node(&mut conn, 1).unwrap().topology_revision, revision + 1);
    for tunnel in topology_snapshot(&mut conn, 1, 0).unwrap().tunnels {
        assert_eq!(tunnel.fec, tunnel.endpoint_ipv6);
    }
    assert!(crate::admin::apply(&mut conn, &command("enable-first", Action::SetMeshFec { id: 1, fec: true })).unwrap().is_ok());
    assert!(crate::admin::apply(&mut conn, &command("enable-second", Action::SetMeshFec { id: 2, fec: true })).unwrap().is_ok());
    assert!(crate::admin::apply(&mut conn, &command("disable-first", Action::SetMeshFec { id: 1, fec: false })).unwrap().is_ok());
    assert!(topology_snapshot(&mut conn, 2, 0).unwrap().tunnels.iter().all(|t| t.fec));
    // Leaving the FEC-owning mesh restores the remaining mesh's policy.
    assert!(crate::admin::apply(&mut conn, &command("leave", Action::RemoveMembership { mesh_id: 2, node_id: 2 })).unwrap().is_ok());
    assert!(topology_snapshot(&mut conn, 2, 0).unwrap().tunnels.iter().all(|t| t.fec == t.endpoint_ipv6));
    // Missing FEC retains old creation fingerprints and defaults to disabled.
    let old = r#"{"action":"create_mesh","name":"legacy","auto_wireguard":true,"mtu":1420}"#;
    let action: Action = serde_json::from_str(old).unwrap();
    assert_eq!(serde_json::to_string(&action).unwrap(), old);
    assert!(crate::admin::apply(&mut conn, &command("legacy", action)).unwrap().is_ok());
    assert_eq!(crate::admin::read(&mut conn, Operation::Inventory).unwrap()["meshes"][2]["fec"], false);
    assert!(crate::admin::apply(&mut conn, &command("no-auto", Action::CreateMesh {
        name: "no-auto".into(), auto_wireguard: false, mtu: 0, fec: false, faketcp: false,
        wireguard_family: None,
        auto_l2tp_v2: false, auto_l2tp_v3: false,
        auto_l2tp_v2_mtu: None, auto_l2tp_v3_mtu: None,
        dedicated_wireguard: false,
        topology: Default::default(),
        auto_openvpn: false,
        openvpn_family: None,
        openvpn_mtu: None,
    })).unwrap().is_ok());
    for (key, action) in [
        ("bad-create", Action::CreateMesh { name: "bad".into(), auto_wireguard: false, mtu: 0, fec: true, faketcp: false, wireguard_family: None, auto_l2tp_v2: false, auto_l2tp_v3: false, auto_l2tp_v2_mtu: None, auto_l2tp_v3_mtu: None, dedicated_wireguard: false, topology: Default::default(), auto_openvpn: false, openvpn_family: None, openvpn_mtu: None }),
        ("bad-update", Action::SetMeshFec { id: 4, fec: true }),
        ("missing", Action::SetMeshFec { id: 999, fec: true }),
    ] {
        assert!(crate::admin::apply(&mut conn, &command(key, action)).unwrap().is_err());
    }
}

#[test]
fn mesh_faketcp_policy_preserves_shared_and_explicit_settings() {
    use crate::admin::{Action, Mutation, Operation};
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    migrate(&mut conn, true).unwrap();
    conn.batch_execute("INSERT INTO nodes(id,name,auth_key) VALUES(1,'a','a'),(2,'b','b'),(3,'c','c');
        INSERT INTO application_kv SELECT 'wireguard_key/' || id, json_object('public_key',auth_key,'created_at','2026-01-01') FROM nodes;
        INSERT INTO node_control_identities(node_id,peer_id,signing_key,encryption_key) VALUES(1,'a','a','a'),(2,'b','b','b'),(3,'c','c','c');").unwrap();
    let at = chrono::Utc::now().naive_utc();
    let command = |key: &str, action| Mutation { request_id: key.into(), action, applied_at: at };
    for (id, faketcp) in [(1, false), (2, true)] {
        assert!(crate::admin::apply(&mut conn, &command(&format!("create-{id}"), Action::CreateMesh {
            name: format!("mesh-{id}"), auto_wireguard: true, mtu: 1420, fec: false, faketcp,
            wireguard_family: None,
            auto_l2tp_v2: false, auto_l2tp_v3: false,
            auto_l2tp_v2_mtu: None, auto_l2tp_v3_mtu: None,
            dedicated_wireguard: false,
            topology: Default::default(),
            auto_openvpn: false,
            openvpn_family: None,
            openvpn_mtu: None,
        })).unwrap().is_ok());
        for node_id in [1, 2] {
            assert!(crate::admin::apply(&mut conn, &command(&format!("join-{id}-{node_id}"), Action::AddMembership { mesh_id: id, node_id, group: None })).unwrap().is_ok());
        }
    }
    assert!(topology_snapshot(&mut conn, 1, 0).unwrap().tunnels.iter().all(|t| t.faketcp));
    create_wireguard_tunnel(&mut conn, 1, 3, 1420, false).unwrap();
    conn.batch_execute("UPDATE wireguard_tunnels SET faketcp=1 WHERE endpoint_ipv6=1").unwrap();
    let disable = command("disable", Action::SetMeshFaketcp { id: 2, faketcp: false });
    let revision = control_identity_for_node(&mut conn, 1).unwrap().topology_revision;
    let result = crate::admin::apply(&mut conn, &disable).unwrap();
    assert_eq!(crate::admin::apply(&mut conn, &disable).unwrap(), result);
    assert_eq!(control_identity_for_node(&mut conn, 1).unwrap().topology_revision, revision + 1);
    assert!(topology_snapshot(&mut conn, 1, 0).unwrap().tunnels.iter().all(|t| t.faketcp == t.endpoint_ipv6));
    assert!(crate::admin::apply(&mut conn, &command("enable-1", Action::SetMeshFaketcp { id: 1, faketcp: true })).unwrap().is_ok());
    assert!(crate::admin::apply(&mut conn, &command("enable-2", Action::SetMeshFaketcp { id: 2, faketcp: true })).unwrap().is_ok());
    assert!(crate::admin::apply(&mut conn, &command("disable-1", Action::SetMeshFaketcp { id: 1, faketcp: false })).unwrap().is_ok());
    assert!(topology_snapshot(&mut conn, 2, 0).unwrap().tunnels.iter().all(|t| t.faketcp));
    assert!(crate::admin::apply(&mut conn, &command("leave", Action::RemoveMembership { mesh_id: 2, node_id: 2 })).unwrap().is_ok());
    assert!(topology_snapshot(&mut conn, 2, 0).unwrap().tunnels.iter().all(|t| t.faketcp == t.endpoint_ipv6));
    let old = r#"{"action":"create_mesh","name":"legacy","auto_wireguard":false,"mtu":0}"#;
    let action: Action = serde_json::from_str(old).unwrap();
    assert_eq!(serde_json::to_string(&action).unwrap(), old);
    assert!(crate::admin::apply(&mut conn, &command("legacy", action)).unwrap().is_ok());
    assert_eq!(crate::admin::read(&mut conn, Operation::Inventory).unwrap()["meshes"][2]["faketcp"], false);
    for (key, action) in [
        ("bad-create", Action::CreateMesh { name: "bad".into(), auto_wireguard: false, mtu: 0, fec: false, faketcp: true, wireguard_family: None, auto_l2tp_v2: false, auto_l2tp_v3: false, auto_l2tp_v2_mtu: None, auto_l2tp_v3_mtu: None, dedicated_wireguard: false, topology: Default::default(), auto_openvpn: false, openvpn_family: None, openvpn_mtu: None }),
        ("bad-update", Action::SetMeshFaketcp { id: 3, faketcp: true }),
        ("missing", Action::SetMeshFaketcp { id: 999, faketcp: true }),
    ] {
        assert!(crate::admin::apply(&mut conn, &command(key, action)).unwrap().is_err());
    }
}

#[test]
fn rename_mesh_and_invalidate_invite_receipts_and_rollback() {
    use crate::admin::{Action, Mutation, Operation};
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    migrate(&mut conn, true).unwrap();
    let at = chrono::Utc::now().naive_utc();
    let mesh = create_mesh_group(&mut conn, "original", true, 1280).unwrap();
    let rename = Mutation {
        request_id: "rename".into(),
        action: Action::RenameMesh {
            id: mesh,
            name: "renamed".into(),
        },
        applied_at: at,
    };
    let invite = InviteCommand {
        request_id: "invite".into(),
        id: 1,
        code: "secret".into(),
        expires_at: None,
        max_uses: None,
        join_mesh: Some(mesh),
        group: None,
        applied_at: at,
    };
    assert!(apply_invite(&mut conn, &invite).unwrap().is_ok());
    // Multiple cached successes can depend on the same code; preserve every fingerprint.
    conn.batch_execute("INSERT INTO application_kv SELECT 'operator_invite_result/alias',value FROM application_kv WHERE key='operator_invite_result/invite';
        CREATE TEMP TABLE original_fingerprints AS SELECT key,json_extract(value,'$.fingerprint') AS fingerprint FROM application_kv WHERE substr(key,1,23)='operator_invite_result/';
        CREATE TRIGGER fail_receipt BEFORE INSERT ON application_kv WHEN substr(NEW.key,1,21)='administrator_result/' BEGIN SELECT RAISE(ABORT,'failure'); END;").unwrap();
    let before = crate::admin::read(&mut conn, Operation::Inventory).unwrap();
    assert!(crate::admin::apply(&mut conn, &rename).is_err());
    assert_eq!(
        crate::admin::read(&mut conn, Operation::Inventory).unwrap(),
        before
    );
    let invalidate = Mutation {
        request_id: "invalidate".into(),
        action: Action::InvalidateInvite { id: 1 },
        applied_at: at,
    };
    assert!(crate::admin::apply(&mut conn, &invalidate).is_err());
    assert_eq!(
        apply_invite(&mut conn, &invite).unwrap(),
        Ok("secret".into())
    );
    assert_eq!(
        crate::admin::read(&mut conn, Operation::Inventory).unwrap(),
        before
    );
    conn.batch_execute("DROP TRIGGER fail_receipt").unwrap();
    for command in [&rename, &invalidate] {
        let result = crate::admin::apply(&mut conn, command).unwrap();
        assert!(result.is_ok());
        assert_eq!(crate::admin::apply(&mut conn, command).unwrap(), result);
    }
    let renamed = crate::admin::read(&mut conn, Operation::Inventory).unwrap();
    let mut expected = before;
    expected["meshes"][0]["name"] = "renamed".into();
    expected["invites"] = serde_json::json!([]);
    assert_eq!(renamed, expected);
    for request_id in ["invite", "alias"] {
        assert_eq!(
            apply_invite(
                &mut conn,
                &InviteCommand {
                    request_id: request_id.into(),
                    ..invite.clone()
                }
            )
            .unwrap(),
            Err("invite invalidated by administrator".into())
        );
    }
    conn.batch_execute("CREATE TEMP TABLE fingerprint_check(n INTEGER CHECK(n=0)); INSERT INTO fingerprint_check SELECT COUNT(*) FROM application_kv r JOIN original_fingerprints o USING(key) WHERE json_extract(r.value,'$.fingerprint')!=o.fingerprint;").unwrap();
    assert!(get_invites(&mut conn).unwrap().is_empty());
    for action in [
        Action::RenameMesh {
            id: mesh,
            name: "different".into(),
        },
        Action::InvalidateInvite { id: 2 },
    ] {
        let request_id = if matches!(action, Action::RenameMesh { .. }) {
            "rename"
        } else {
            "invalidate"
        };
        assert_eq!(
            crate::admin::apply(
                &mut conn,
                &Mutation {
                    request_id: request_id.into(),
                    action,
                    applied_at: at
                }
            )
            .unwrap(),
            Err("idempotency key conflict".into())
        );
    }
    for (index, action) in [
        Action::RenameMesh {
            id: 0,
            name: "valid".into(),
        },
        Action::RenameMesh {
            id: i32::MAX,
            name: "valid".into(),
        },
        Action::RenameMesh {
            id: mesh,
            name: " \t".into(),
        },
        Action::RenameMesh {
            id: mesh,
            name: "a\nb".into(),
        },
        Action::RenameMesh {
            id: mesh,
            name: "é".repeat(129),
        },
        Action::InvalidateInvite { id: -1 },
        Action::InvalidateInvite { id: i32::MAX },
    ]
    .into_iter()
    .enumerate()
    {
        let command = Mutation {
            request_id: format!("invalid-{index}"),
            action,
            applied_at: at,
        };
        let result = crate::admin::apply(&mut conn, &command).unwrap();
        assert!(result.is_err());
        assert_eq!(crate::admin::apply(&mut conn, &command).unwrap(), result);
        assert_eq!(
            crate::admin::read(&mut conn, Operation::Inventory).unwrap(),
            renamed
        );
    }
}

#[test]
fn management_rejection_invite_invalidation_and_implicit_id_nonreuse() {
    use crate::admin::{Action, IntentKind, Mutation};
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    migrate(&mut conn, true).unwrap();
    conn.batch_execute("INSERT INTO nodes(id,name,auth_key) VALUES(1,'a','a'),(2,'b','b');
        INSERT INTO wireguard_tunnels(id,node_id_peer1,node_id_peer2,endpoint_ipv6) VALUES(1,1,2,0);").unwrap();
    let at = chrono::Utc::now().naive_utc();
    for (index, action) in [
        Action::AddMembership {
            mesh_id: 99,
            node_id: 1, group: None
        },
        Action::RemoveMembership {
            mesh_id: 99,
            node_id: 1,
        },
        Action::DeleteMesh { id: 99 },
        Action::DeleteNode { id: 99 },
        Action::RemoveTunnelIntent {
            tunnel_id: 99,
            kind: IntentKind::Legacy,
        },
    ]
    .into_iter()
    .enumerate()
    {
        let before = crate::admin::read(&mut conn, crate::admin::Operation::Inventory).unwrap();
        assert!(
            crate::admin::apply(
                &mut conn,
                &Mutation {
                    request_id: format!("rejected-{index}"),
                    action,
                    applied_at: at,
                }
            )
            .unwrap()
            .is_err()
        );
        assert_eq!(
            crate::admin::read(&mut conn, crate::admin::Operation::Inventory).unwrap(),
            before
        );
    }
    let mesh = create_mesh_group(&mut conn, "mesh", false, 1280).unwrap();
    let invite = InviteCommand {
        request_id: "mesh-invite".into(),
        id: 1,
        code: "mesh-code".into(),
        expires_at: None,
        max_uses: Some(2),
        join_mesh: Some(mesh),
        group: None,
        applied_at: at,
    };
    assert!(apply_invite(&mut conn, &invite).unwrap().is_ok());
    #[derive(QueryableByName)]
    struct Fingerprint {
        #[diesel(sql_type = diesel::sql_types::Text)]
        fingerprint: String,
    }
    let fingerprint = diesel::sql_query(
        "SELECT json_extract(value,'$.fingerprint') AS fingerprint FROM application_kv WHERE key='operator_invite_result/mesh-invite'",
    )
    .get_result::<Fingerprint>(&mut conn)
    .unwrap()
    .fingerprint;
    conn.batch_execute("CREATE TRIGGER fail_mesh_delete BEFORE DELETE ON mesh_groups BEGIN SELECT RAISE(ABORT,'failure'); END;").unwrap();
    let deletion = Mutation {
        request_id: "delete-mesh".into(),
        action: Action::DeleteMesh { id: mesh },
        applied_at: at,
    };
    assert!(crate::admin::apply(&mut conn, &deletion).is_err());
    assert_eq!(
        apply_invite(&mut conn, &invite).unwrap(),
        Ok("mesh-code".into())
    );
    assert_eq!(get_invites(&mut conn).unwrap().len(), 1);
    conn.batch_execute("DROP TRIGGER fail_mesh_delete").unwrap();
    assert!(crate::admin::apply(&mut conn, &deletion).unwrap().is_ok());
    assert_eq!(
        apply_invite(&mut conn, &invite).unwrap(),
        Err("invite invalidated by mesh deletion".into())
    );
    assert!(get_invites(&mut conn).unwrap().is_empty());
    assert_eq!(
        diesel::sql_query(
            "SELECT json_extract(value,'$.fingerprint') AS fingerprint FROM application_kv WHERE key='operator_invite_result/mesh-invite'"
        )
        .get_result::<Fingerprint>(&mut conn)
        .unwrap()
        .fingerprint,
        fingerprint
    );
    assert!(create_mesh_group(&mut conn, "replacement", false, 1280).unwrap() > mesh);
    conn.batch_execute("INSERT INTO invites(code) VALUES('node-invite');")
        .unwrap();
    let highest = register_node(&mut conn, "highest", "node-invite")
        .unwrap()
        .0;
    assert!(
        crate::admin::apply(
            &mut conn,
            &Mutation {
                request_id: "delete-highest-node".into(),
                action: Action::DeleteNode { id: highest },
                applied_at: at,
            }
        )
        .unwrap()
        .is_ok()
    );
    assert!(
        register_node(&mut conn, "replacement", "node-invite")
            .unwrap()
            .0
            > highest
    );
}

#[test]
fn invite_settings_retry_restart_conflict_rollback_and_determinism() {
    let path = std::env::temp_dir().join(format!("cat4igp-invite-{}.sqlite", Uuid::new_v4()));
    let mut first = SqliteConnection::establish(path.to_str().unwrap()).unwrap();
    let mut second = SqliteConnection::establish(":memory:").unwrap();
    let time = chrono::DateTime::from_timestamp(1_790_812_800, 0)
        .unwrap()
        .naive_utc();
    let init = InitializeCommand {
        signing_private_key: crate::hex_encode(
            &libp2p::identity::Keypair::generate_ed25519()
                .to_protobuf_encoding()
                .unwrap(),
        ),
        encryption_private_key: "01".repeat(32),
        network_id: "network".into(),
        applied_at: time,
    };
    let mut command = InviteCommand {
        request_id: "retry".into(),
        id: 7,
        code: "selected-code".into(),
        expires_at: None,
        max_uses: Some(1),
        join_mesh: None,
        group: None,
        applied_at: time,
    };
    for conn in [&mut first, &mut second] {
        migrate(conn, true).unwrap();
        conn.batch_execute("CREATE TRIGGER fail_setting BEFORE INSERT ON settings WHEN NEW.key = 'control_network_id' BEGIN SELECT RAISE(ABORT, 'failure'); END;").unwrap();
        assert!(apply_initialization(conn, &init).is_err());
        assert!(matches!(
            get_setting(conn, "control_private_key"),
            Err(diesel::result::Error::NotFound)
        ));
        conn.batch_execute("DROP TRIGGER fail_setting").unwrap();
        apply_initialization(conn, &init).unwrap();
        conn.batch_execute("CREATE TRIGGER fail_invite_result BEFORE INSERT ON application_kv WHEN substr(NEW.key,1,23)='operator_invite_result/' BEGIN SELECT RAISE(ABORT, 'failure'); END;").unwrap();
        assert!(apply_invite(conn, &command).is_err());
        assert!(get_invites(conn).unwrap().is_empty());
        conn.batch_execute("DROP TRIGGER fail_invite_result")
            .unwrap();
        assert_eq!(
            apply_invite(conn, &command).unwrap(),
            Ok("selected-code".into())
        );
        assert_eq!(
            apply_invite(conn, &command).unwrap(),
            Ok("selected-code".into())
        );
    }
    let serialized = serde_json::to_string(&command).unwrap();
    let replay: InviteCommand = serde_json::from_str(&serialized).unwrap();
    assert_eq!(
        apply_invite(&mut second, &replay).unwrap(),
        Ok("selected-code".into())
    );
    let a = get_invites(&mut first).unwrap().remove(0);
    let b = get_invites(&mut second).unwrap().remove(0);
    assert_eq!(
        (a.id, a.code, a.created_at, a.used_count),
        (b.id, b.code, b.created_at, b.used_count)
    );
    assert_eq!(
        get_setting(&mut first, "control_private_key").unwrap(),
        get_setting(&mut second, "control_private_key").unwrap()
    );
    drop(first);
    let mut first = SqliteConnection::establish(path.to_str().unwrap()).unwrap();
    command.id = 8;
    command.code = "new-randomness".into();
    command.applied_at += chrono::Duration::days(1);
    assert_eq!(
        apply_invite(&mut first, &command).unwrap(),
        Ok("selected-code".into())
    );
    command.max_uses = Some(2);
    assert!(apply_invite(&mut first, &command).unwrap().is_err());
    assert_eq!(get_invites(&mut first).unwrap().len(), 1);
    command.request_id = "invalid-mesh".into();
    command.join_mesh = Some(99);
    assert!(apply_invite(&mut first, &command).unwrap().is_err());
    first.batch_execute("INSERT INTO mesh_groups (id, name, auto_wireguard, auto_wireguard_mtu, created_at) VALUES (99, 'mesh', 0, 0, '2026-01-01')").unwrap();
    assert!(apply_invite(&mut first, &command).unwrap().is_err());
    let replacement = InitializeCommand {
        network_id: "replacement".into(),
        applied_at: command.applied_at,
        ..init
    };
    apply_initialization(&mut first, &replacement).unwrap();
    assert_eq!(
        get_setting(&mut first, "control_network_id").unwrap(),
        "network"
    );
    drop(first);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn schema_repairs_preserve_legacy_data() {
    for duplicates in [
        "INSERT INTO settings (key, value, created_at, updated_at) VALUES ('key', 'a', '2026-01-01', '2026-01-01'), ('key', 'b', '2026-01-01', '2026-01-01')",
        "INSERT INTO mesh_group_memberships (mesh_group_id, node_id, created_at) VALUES (1, 2, '2026-01-01'), (1, 2, '2026-01-01')",
    ] {
        let mut conn = SqliteConnection::establish(":memory:").unwrap();
        let mut migrations =
            <EmbeddedMigrations as MigrationSource<diesel::sqlite::Sqlite>>::migrations(
                &MIGRATIONS,
            )
            .unwrap();
        migrations.sort_by(|a, b| a.name().version().cmp(&b.name().version()));
        assert!(conn.applied_migrations().unwrap().is_empty());
        conn.run_migrations(&migrations[..5]).unwrap();
        conn.batch_execute(duplicates).unwrap();
        let error = migrate(&mut conn, true).unwrap_err();
        assert!(error.contains("repair_duplicate"), "{error}");
        assert_eq!(conn.applied_migrations().unwrap().len(), 5);
        let count = if duplicates.contains("settings") {
            crate::schema::settings::table
                .count()
                .get_result::<i64>(&mut conn)
                .unwrap()
        } else {
            crate::schema::mesh_group_memberships::table
                .count()
                .get_result::<i64>(&mut conn)
                .unwrap()
        };
        assert_eq!(count, 2);
    }
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    migrate(&mut conn, true).unwrap();
    set_setting(&mut conn, "key", "a").unwrap();
    set_setting(&mut conn, "key", "b").unwrap();
    assert_eq!(get_setting(&mut conn, "key").unwrap(), "b");
    let mesh = create_mesh_group(&mut conn, "mesh", false, 1280).unwrap();
    join_mesh(&mut conn, 1, mesh).unwrap();
    join_mesh(&mut conn, 1, mesh).unwrap();
    assert_eq!(
        crate::schema::mesh_group_memberships::table
            .count()
            .get_result::<i64>(&mut conn)
            .unwrap(),
        1
    );
}

#[test]
fn deterministic_answer_retry_and_atomic_rollback() {
    let command = AnswerCommand {
        node_id: 1,
        request_id: "retry-1".into(),
        answer: cat4igp_shared::control::TunnelAnswer {
            tunnel_id: 1,
            endpoint: Some("192.0.2.1:1234".into()),
            decline_type: None,
            refresh: None,
        },
        applied_at: chrono::DateTime::from_timestamp(1_790_812_800, 0)
            .unwrap()
            .naive_utc(),
    };
    let setup = || {
        let mut conn = SqliteConnection::establish(":memory:").unwrap();
        migrate(&mut conn, true).unwrap();
        conn.batch_execute("INSERT INTO nodes (id, name, auth_key) VALUES (1, 'a', 'a'), (2, 'b', 'b');
            INSERT INTO node_control_identities (node_id, peer_id, signing_key, encryption_key) VALUES (1, 'a', 'a', 'a'), (2, 'b', 'b', 'b');
            INSERT INTO wireguard_tunnels (id, node_id_peer1, node_id_peer2, endpoint_ipv6) VALUES (1, 1, 2, 0);").unwrap();
        for node in [1, 2] {
            set_feature_support(&mut conn, node, cat4igp_shared::control::FeatureSupport {
                wireguard: true, ..Default::default()
            }).unwrap();
        }
        conn
    };
    let mut first = setup();
    let mut second = setup();
    for conn in [&mut first, &mut second] {
        assert_eq!(apply_answer(conn, &command).unwrap(), AnswerOutcome::Accepted(Some((1, 2))));
        assert_eq!(apply_answer(conn, &command).unwrap(), AnswerOutcome::Accepted(None));
        assert_eq!(
            control_identity_for_node(conn, 1)
                .unwrap()
                .topology_revision,
            1
        );
        assert_eq!(
            control_identity_for_node(conn, 2)
                .unwrap()
                .topology_revision,
            1
        );
    }
    let rows = |conn: &mut SqliteConnection| {
        crate::schema::wireguard_tunnels::table
            .select((
                crate::schema::wireguard_tunnels::endpoint_peer1,
                crate::schema::wireguard_tunnels::updated_at,
            ))
            .first::<(Option<String>, chrono::NaiveDateTime)>(conn)
            .unwrap()
    };
    assert_eq!(rows(&mut first), rows(&mut second));
    let mut conflict = command;
    conflict.answer.endpoint = Some("192.0.2.2:1234".into());
    assert_eq!(
        apply_answer(&mut first, &conflict).unwrap(),
        AnswerOutcome::Rejected("request ID reused with different answer".into())
    );
    conflict.request_id = "retry-2".into();
    first.batch_execute("CREATE TRIGGER fail_result BEFORE INSERT ON application_kv WHEN substr(NEW.key,1,22)='control_answer_result/' BEGIN SELECT RAISE(ABORT, 'disk failure'); END;").unwrap();
    assert!(apply_answer(&mut first, &conflict).is_err());
    assert_eq!(rows(&mut first), rows(&mut second));
    assert_eq!(
        control_identity_for_node(&mut first, 1)
            .unwrap()
            .topology_revision,
        1
    );
    first.batch_execute("DROP TRIGGER fail_result").unwrap();
    assert_eq!(apply_answer(&mut first, &conflict).unwrap(), AnswerOutcome::Accepted(Some((1, 2))));
    conflict.node_id = 3;
    assert_eq!(
        apply_answer(&mut first, &conflict).unwrap(),
        AnswerOutcome::Rejected("unknown tunnel or unauthorized peer".into())
    );
}

#[test]
fn fresh_id_answer_deduplication_preserves_state_transitions_and_refresh_guard() {
    use cat4igp_shared::control::{FeatureSupport, RefreshAnswer, RefreshMode, RefreshOffer, RefreshStage, TunnelAnswer};

    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    migrate(&mut conn, true).unwrap();
    conn.batch_execute("INSERT INTO nodes (id, name, auth_key) VALUES (1, 'a', 'a'), (2, 'b', 'b');
        INSERT INTO node_control_identities (node_id, peer_id, signing_key, encryption_key) VALUES (1, 'a', 'a', 'a'), (2, 'b', 'b', 'b');
        INSERT INTO application_kv VALUES ('wireguard_key/1', json_object('public_key','old1')), ('wireguard_key/2', json_object('public_key','old2'));
        INSERT INTO wireguard_tunnels (id, node_id_peer1, node_id_peer2, endpoint_ipv6, endpoint_peer1, peer1_answered)
            VALUES (1, 1, 2, 0, '192.0.2.1:1234', 1);").unwrap();
    for node in [1, 2] {
        set_feature_support(&mut conn, node, FeatureSupport {
            wireguard: true, refresh_dual_link: true, ..Default::default()
        }).unwrap();
    }
    let at = chrono::DateTime::from_timestamp(1_790_812_800, 0).unwrap().naive_utc();
    let answer = |step, endpoint: Option<&str>, decline_type| AnswerCommand {
        node_id: 2,
        request_id: format!("answer-{step}"),
        applied_at: at + chrono::Duration::seconds(step),
        answer: TunnelAnswer { tunnel_id: 1, endpoint: endpoint.map(str::to_owned), decline_type, refresh: None },
    };
    let changed = AnswerOutcome::Accepted(Some((1, 2)));
    let unchanged = AnswerOutcome::Accepted(None);
    let decline = answer(1, None, Some(3));
    let duplicate_decline = answer(2, None, Some(3));
    let current = answer(3, Some("192.0.2.2:1234"), None);
    let moved = answer(4, Some("192.0.2.2:4321"), None);
    for (command, outcome, revision, updated, status) in [
        (&decline, &changed, 1, decline.applied_at, 3),
        (&duplicate_decline, &unchanged, 1, decline.applied_at, 3),
        (&current, &changed, 2, current.applied_at, 1),
        (&moved, &changed, 3, moved.applied_at, 1),
        (&duplicate_decline, &unchanged, 3, moved.applied_at, 1),
    ] {
        assert_eq!(&apply_answer(&mut conn, command).unwrap(), outcome);
        let tunnel = &get_wireguard_answers(&mut conn, 2).unwrap()[0];
        assert_eq!((tunnel.peer2_answered, tunnel.updated_at), (status, updated));
        for node in [1, 2] {
            assert_eq!(control_identity_for_node(&mut conn, node).unwrap().topology_revision, revision);
        }
    }
    let mut offer = answer(5, None, None);
    offer.answer.refresh = Some(RefreshAnswer {
        generation: 1,
        stage: RefreshStage::Offer,
        offer: Some(RefreshOffer {
            endpoint: "192.0.2.2:1111".into(),
            public_key: "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        }),
    });
    let unsupported = AnswerOutcome::Rejected("both peers must support WireGuard port rotation".into());
    assert_eq!(apply_answer(&mut conn, &offer).unwrap(), unsupported);
    let features = FeatureSupport { wireguard: true, refresh_dual_link: true, wireguard_port_rotation: true, ..Default::default() };
    set_feature_support(&mut conn, 2, features).unwrap();
    offer.request_id = "one-capable-peer".into();
    assert_eq!(apply_answer(&mut conn, &offer).unwrap(), unsupported);
    assert_eq!(get_wireguard_answers(&mut conn, 2).unwrap()[0].endpoint_peer2.as_deref(), Some("192.0.2.2:4321"));
    set_feature_support(&mut conn, 1, features).unwrap();
    offer.request_id = "two-capable-peers".into();
    assert_eq!(apply_answer(&mut conn, &offer).unwrap(), changed);
    let state = crate::refresh::load(&mut conn, 1).unwrap();
    assert_eq!(state.mode, RefreshMode::Current);
    assert!(crate::refresh::has_pending(&state));
    assert_eq!(apply_answer(&mut conn, &moved).unwrap(), unchanged);
    let pending = answer(6, Some("192.0.2.2:4321"), None);
    assert_eq!(apply_answer(&mut conn, &pending).unwrap(), AnswerOutcome::Rejected("refresh in progress".into()));
    offer.request_id = "abort".into();
    offer.applied_at = at + chrono::Duration::seconds(7);
    offer.answer.refresh = Some(RefreshAnswer { generation: 1, stage: RefreshStage::Abort, offer: None });
    assert_eq!(apply_answer(&mut conn, &offer).unwrap(), changed);
    assert_eq!(apply_answer(&mut conn, &pending).unwrap(), AnswerOutcome::Rejected("refresh in progress".into()));
    let final_decline = answer(8, None, Some(5));
    assert_eq!(apply_answer(&mut conn, &final_decline).unwrap(), changed);
    let tunnel = &get_wireguard_answers(&mut conn, 2).unwrap()[0];
    use cat4igp_shared::custom_type::WireguardAnswered;
    assert_eq!((tunnel.peer2_answered, tunnel.endpoint_peer2.as_deref()), (5, None));
    assert_eq!(topology_snapshot(&mut conn, 1, 6).unwrap().tunnels[0].remote_response, WireguardAnswered::RejectedNoIpStack);
    assert_eq!(topology_snapshot(&mut conn, 2, 6).unwrap().tunnels[0].local_answered, WireguardAnswered::RejectedNoIpStack);
    set_feature_support(&mut conn, 1, FeatureSupport { wireguard_extended_answers: true, ..FeatureSupport::server() }).unwrap();
    assert_eq!(topology_snapshot(&mut conn, 1, 7).unwrap().tunnels[0].remote_response, WireguardAnswered::RejectedPortExhausted);
}

#[test]
fn enrollment_retry_restart_conflict_and_rollback() {
    use cat4igp_shared::control::{ControlResponse, EnrollmentRequest, EnrollmentResponse};
    let path = std::env::temp_dir().join(format!("cat4igp-enrollment-{}.sqlite", Uuid::new_v4()));
    let setup = |conn: &mut SqliteConnection| {
        migrate(conn, true).unwrap();
        conn.batch_execute("INSERT INTO invites (code, max_uses, override_join_mesh) VALUES ('invite', 1, 1);
            INSERT INTO mesh_groups (id, name, auto_wireguard, auto_wireguard_mtu, created_at, auto_wireguard_fec) VALUES (1, 'mesh', 1, 1280, '2026-01-01 00:00:00', 1);
            INSERT INTO nodes (id, name, auth_key) VALUES (1, 'existing', 'existing');
            INSERT INTO node_control_identities (node_id, peer_id, signing_key, encryption_key) VALUES (1, 'existing', 'key', 'key');
            INSERT INTO mesh_group_memberships (mesh_group_id, node_id, created_at) VALUES (1, 1, '2026-01-01 00:00:00');
            INSERT INTO application_kv VALUES ('wireguard_key/1',json_object('public_key','key','created_at','2026-01-01'));").unwrap();
    };
    let mut conn = SqliteConnection::establish(path.to_str().unwrap()).unwrap();
    setup(&mut conn);
    let mut command = EnrollmentCommand {
        allocation: prepare_enrollment_allocation(&mut conn, "invite").unwrap(),
        request: EnrollmentRequest {
            request_id: "retry".into(),
            node_name: "new".into(),
            invitation_code: "invite".into(),
            client_peer_id: "peer".into(),
            client_signing_key: "signing".into(),
            client_encryption_key: "encryption".into(),
            wireguard_public_key: "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        },
        node_id: 2,
        auth_key: "explicit-auth".into(),
        applied_at: chrono::DateTime::from_timestamp(1_790_812_800, 0)
            .unwrap()
            .naive_utc(),
        response: EnrollmentResponse {
            node_id: 2,
            topology_revision: 0,
            network_id: "network".into(),
            controller_signing_key: "controller".into(),
            controller_encryption_key: "controller-encryption".into(),
        },
    };
    for key in ["wg", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA!", "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA__"] {
        command.request.wireguard_public_key = key.into();
        assert!(matches!(apply_enrollment(&mut conn, &command).unwrap().0, ControlResponse::Rejected(_)));
        assert_eq!(get_invites(&mut conn).unwrap()[0].used_count, 0);
        assert_eq!(get_node_list(&mut conn).unwrap().len(), 1);
    }
    command.request.wireguard_public_key = "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into();
    conn.batch_execute("CREATE TRIGGER fail_enrollment BEFORE INSERT ON application_kv WHEN substr(NEW.key,1,26)='control_enrollment_result/' BEGIN SELECT RAISE(ABORT, 'disk failure'); END;").unwrap();
    assert!(apply_enrollment(&mut conn, &command).is_err());
    assert_eq!(get_invites(&mut conn).unwrap()[0].used_count, 0);
    assert_eq!(get_node_list(&mut conn).unwrap().len(), 1);
    assert_eq!(
        control_identity_for_node(&mut conn, 1)
            .unwrap()
            .topology_revision,
        0
    );
    assert!(get_wireguard_answers(&mut conn, 1).unwrap().is_empty());
    conn.batch_execute("DROP TRIGGER fail_enrollment").unwrap();
    let (original, snapshots) = apply_enrollment(&mut conn, &command).unwrap();
    assert!(
        matches!(&original, ControlResponse::Enrolled(result) if result.node_id == 2 && result.topology_revision == 1)
    );
    assert_eq!(snapshots.len(), 2);
    assert!(snapshots.iter().all(|s| s.tunnels.len() == 2 && s.tunnels.iter().all(|t| t.fec)));
    let mut replica = SqliteConnection::establish(":memory:").unwrap();
    setup(&mut replica);
    let replay = apply_enrollment(&mut replica, &command).unwrap();
    assert_eq!(
        serde_json::to_string(&snapshots).unwrap(),
        serde_json::to_string(&replay.1).unwrap()
    );
    drop(conn);
    let mut conn = SqliteConnection::establish(path.to_str().unwrap()).unwrap();
    // New ingress randomness/time and subsequent revisions cannot change the original reply.
    command.auth_key = "different".into();
    command.node_id = 3;
    command.applied_at += chrono::Duration::days(1);
    command.response.network_id = "changed-ingress-context".into();
    bump_control_revision(&mut conn, 2).unwrap();
    let (retry, pushes) = apply_enrollment(&mut conn, &command).unwrap();
    assert_eq!(
        serde_json::to_string(&original).unwrap(),
        serde_json::to_string(&retry).unwrap()
    );
    assert!(pushes.is_empty());
    command.request.client_peer_id = "different-principal".into();
    assert!(matches!(
        apply_enrollment(&mut conn, &command).unwrap().0,
        ControlResponse::Rejected(_)
    ));
    command.request.client_peer_id = "peer".into();
    command.request.wireguard_public_key = "conflicting".into();
    assert!(matches!(
        apply_enrollment(&mut conn, &command).unwrap().0,
        ControlResponse::Rejected(_)
    ));
    command.request.wireguard_public_key = "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into();
    command.request.request_id = "another-id".into();
    assert!(matches!(
        apply_enrollment(&mut conn, &command).unwrap().0,
        ControlResponse::Rejected(_)
    ));
    assert_eq!(get_invites(&mut conn).unwrap()[0].used_count, 1);
    assert_eq!(get_node_list(&mut conn).unwrap().len(), 2);
    assert_eq!(get_wireguard_answers(&mut conn, 2).unwrap().len(), 2);
    // Rejections do not reserve an identity or request ID, including across restart.
    command.request.client_peer_id = "rejected-peer".into();
    command.request.request_id = "rejected-request".into();
    assert!(matches!(apply_enrollment(&mut conn, &command).unwrap().0, ControlResponse::Rejected(_)));
    conn.batch_execute("CREATE TEMP TABLE rejected_check(ok INTEGER CHECK(ok=1)); INSERT INTO rejected_check SELECT count(*)=0 FROM application_kv WHERE key='control_enrollment_result/rejected-peer'; UPDATE invites SET max_uses = 10;").unwrap();
    drop(conn);
    let mut conn = SqliteConnection::establish(path.to_str().unwrap()).unwrap();
    command.request.client_peer_id = "new-peer".into();
    command.request.request_id = "retry".into();
    command.node_id = 3;
    command.allocation = prepare_enrollment_allocation(&mut conn, "invite").unwrap();
    let success = apply_enrollment(&mut conn, &command).unwrap().0;
    assert!(matches!(success, ControlResponse::Enrolled(_)));
    assert_eq!(serde_json::to_string(&success).unwrap(), serde_json::to_string(&apply_enrollment(&mut conn, &command).unwrap().0).unwrap());
    assert_eq!(get_invites(&mut conn).unwrap()[0].used_count, 2);
    assert_eq!(get_node_list(&mut conn).unwrap().len(), 3);
    // A historical successful receipt remains retryable even if its key is now invalid.
    let mut legacy = command.clone();
    legacy.request.client_peer_id = "legacy-peer".into();
    legacy.request.wireguard_public_key = "legacy-invalid".into();
    let fingerprint = serde_json::to_string(&legacy.request).unwrap();
    let result = serde_json::to_string(&success).unwrap();
    diesel::sql_query("INSERT INTO application_kv VALUES (?, json_object('request_id', ?, 'fingerprint', ?, 'result', ?))")
        .bind::<diesel::sql_types::Text, _>("control_enrollment_result/legacy-peer")
        .bind::<diesel::sql_types::Text, _>(&legacy.request.request_id)
        .bind::<diesel::sql_types::Text, _>(fingerprint)
        .bind::<diesel::sql_types::Text, _>(result)
        .execute(&mut conn).unwrap();
    assert_eq!(serde_json::to_string(&apply_enrollment(&mut conn, &legacy).unwrap().0).unwrap(), serde_json::to_string(&success).unwrap());
    for (peer, update) in [
        (
            "expired",
            "UPDATE invites SET expires_at = '2026-01-01 00:00:00'",
        ),
        (
            "missing-mesh",
            "UPDATE invites SET expires_at = NULL, override_join_mesh = 999",
        ),
    ] {
        conn.batch_execute(update).unwrap();
        command.request.client_peer_id = peer.into();
        command.request.request_id = peer.into();
        assert!(matches!(
            apply_enrollment(&mut conn, &command).unwrap().0,
            ControlResponse::Rejected(_)
        ));
    }
    assert_eq!(get_invites(&mut conn).unwrap()[0].used_count, 2);
    assert_eq!(get_node_list(&mut conn).unwrap().len(), 3);
    drop(conn);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn embedded_migration_lifecycle() {
    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    assert!(migrate(&mut conn, false).is_err());
    migrate(&mut conn, true).unwrap();
    let migration_count = <EmbeddedMigrations as MigrationSource<diesel::sqlite::Sqlite>>::migrations(&MIGRATIONS).unwrap().len();
    assert_eq!(conn.applied_migrations().unwrap().len(), migration_count);
    migrate(&mut conn, true).unwrap();
    migrate(&mut conn, false).unwrap();
    assert_eq!(conn.applied_migrations().unwrap().len(), migration_count);
    crate::schema::node_control_identities::table
        .count()
        .get_result::<i64>(&mut conn)
        .unwrap();

    let mut conn = SqliteConnection::establish(":memory:").unwrap();
    let mut migrations =
        <EmbeddedMigrations as MigrationSource<diesel::sqlite::Sqlite>>::migrations(&MIGRATIONS)
            .unwrap();
    migrations.sort_by(|a, b| a.name().version().cmp(&b.name().version()));
    assert!(conn.applied_migrations().unwrap().is_empty());
    conn.run_migrations(&migrations[..3]).unwrap();
    conn.batch_execute("INSERT INTO wireguard_tunnels (id, node_id_peer1, node_id_peer2, endpoint_ipv6) VALUES (1, 10, 20, 0);
        ALTER TABLE wireguard_tunnels ADD COLUMN faketcp BOOL NOT NULL DEFAULT 0;").unwrap();
    // The UDP migration adds fec before hitting this deliberately conflicting column.
    assert!(migrate(&mut conn, true).is_err());
    assert_eq!(conn.applied_migrations().unwrap().len(), 3);
    assert!(
        conn.batch_execute("SELECT fec FROM wireguard_tunnels")
            .is_err()
    );
    conn.batch_execute("ALTER TABLE wireguard_tunnels DROP COLUMN faketcp")
        .unwrap();
    migrate(&mut conn, true).unwrap();
    use crate::schema::wireguard_tunnels::dsl::*;
    assert_eq!(
        wireguard_tunnels
            .select((id, node_id_peer1, node_id_peer2, fec, faketcp))
            .first::<(i32, i32, i32, bool, bool)>(&mut conn)
            .unwrap(),
        (1, 10, 20, false, false)
    );
    conn.revert_last_migration(MIGRATIONS).unwrap();
    conn.revert_last_migration(MIGRATIONS).unwrap();
    conn.revert_last_migration(MIGRATIONS).unwrap();
    conn.revert_last_migration(MIGRATIONS).unwrap();
    conn.revert_last_migration(MIGRATIONS).unwrap();
    conn.revert_last_migration(MIGRATIONS).unwrap();
    conn.batch_execute("SELECT override_join_mesh FROM invites")
        .unwrap();
    migrate(&mut conn, true).unwrap();
}
