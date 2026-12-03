//! Mount and service description, wire conventions, key and enrolment.

use std::sync::{Arc, atomic::AtomicU64};

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use dcbor::{CBOR, Map};
use identikey_group::{
    Key,
    scenarios::{Chain, SALT, WITNESS2},
};
use identikey_groups::witness::{
    self, BASE_PATH, KEY_FILE, KeyError, KeySource, MountError, Witness,
};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{Group, K, NOW, Refused, W, b58, founding_with, is_receipt_of, settled_in};

async fn key_rows(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM group_witness_keys")
        .fetch_one(pool)
        .await
        .unwrap()
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "identikey-witness-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn witness_off_by_default(pool: PgPool) {
    let off = witness::off_router();
    for path in ["", "/", "/service", "/groups/x/settle", "/custody"] {
        for method in [Method::GET, Method::POST] {
            let request = Request::builder()
                .method(method.clone())
                .uri(format!("{BASE_PATH}{path}"))
                .body(Body::empty())
                .unwrap();
            let response = off.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {path}");
        }
    }
    // No witness table was touched: no key was enrolled.
    assert_eq!(key_rows(&pool).await, 0);
}

#[test]
fn flag_with_another_value() {
    assert!(matches!(witness::flag_from_env(None), Ok(false)));
    assert!(matches!(witness::flag_from_env(Some("1")), Ok(true)));
    for other in ["true", "0", "", "yes", "on", "11"] {
        assert!(witness::flag_from_env(Some(other)).is_err(), "{other:?}");
    }
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn service_map(pool: PgPool) {
    let w = W::new(pool).await;
    let service = w.get("/service").await;
    service.ok(200);
    let roles = service.get("roles").unwrap();
    assert_eq!(
        roles
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r.as_text().unwrap().to_owned())
            .collect::<Vec<_>>(),
        ["witness"]
    );
    let keys = service.get("keys").unwrap();
    let keys: Vec<Key> = keys
        .as_array()
        .unwrap()
        .iter()
        .map(|k| Key::from_cbor(k).unwrap())
        .collect();
    assert_eq!(keys, [w.key()]);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn path_forms(pool: PgPool) {
    let g = Group::founded(pool).await;
    let xid = b58(&g.xid());
    g.w.get(&format!("/groups/{xid}/entries/0")).await.ok(200);
    for seq in ["01", "+0", "-0", "0x0", "", "18446744073709551616"] {
        g.w.get(&format!("/groups/{xid}/entries/{seq}"))
            .await
            .is("malformed");
    }
    let short = bs58::encode([7u8; 31]).into_string();
    let long = bs58::encode([7u8; 33]).into_string();
    for bad in ["not-base58", "0OIl", short.as_str(), long.as_str()] {
        g.w.get(&format!("/groups/{bad}/entries/0"))
            .await
            .is("malformed");
        g.w.post(&format!("/groups/{bad}/head"), vec![0xa0])
            .await
            .is("malformed");
        g.w.post(&format!("/groups/{bad}/settle"), vec![0xa0])
            .await
            .is("malformed");
        g.w.post(&format!("/groups/{bad}/entries"), vec![0xa0])
            .await
            .is("malformed");
    }
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn head_request_is_closed(pool: PgPool) {
    let g = Group::founded(pool).await;
    let path = format!("/groups/{}/head", b58(&g.xid()));
    let mut extra = Map::new();
    extra.insert("nonce", CBOR::to_byte_string([1u8; 32]));
    extra.insert("x", 1u64);
    let mut short = Map::new();
    short.insert("nonce", CBOR::to_byte_string([1u8; 31]));
    let array = CBOR::from(vec![CBOR::from(1u64)]);
    for body in [CBOR::from(extra), CBOR::from(short), array] {
        g.w.post(&path, body.to_cbor_data()).await.is("malformed");
    }
    // Not deterministic CBOR, and no body at all.
    g.w.post(&path, vec![0xbf, 0xff]).await.is("malformed");
    g.w.post(&path, Vec::new()).await.is("malformed");
    assert_eq!(g.w.witness.heads_signed(), 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn body_over_the_limit(pool: PgPool) {
    let g = Group::founded(pool).await;
    let xid = b58(&g.xid());
    let big = vec![0u8; 131_073];
    for route in ["settle", "entries", "head"] {
        g.w.post(&format!("/groups/{xid}/{route}"), big.clone())
            .await
            .is("limit");
    }
    g.w.post("/custody", big).await.is("limit");
    assert!(!g.w.recovering().await);
    assert_eq!(g.w.row_count(&g.xid()).await, 1);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn unknown_path_under_the_base(pool: PgPool) {
    let g = Group::founded(pool).await;
    let xid = b58(&g.xid());
    g.w.get(&format!("/groups/{xid}")).await.is("malformed");
    g.w.call(Method::DELETE, &format!("/groups/{xid}/entries/0"), None)
        .await
        .is("malformed");
    for path in ["", "/", "/nothing", "/groups", "/service/x"] {
        g.w.get(path).await.is("malformed");
    }
    // The routes take their own methods and no other.
    g.w.post("/service", Vec::new()).await.is("malformed");
    g.w.get("/custody").await.is("malformed");
    g.w.get(&format!("/groups/{xid}/settle"))
        .await
        .is("malformed");
    g.w.get(&format!("/groups/{xid}/head"))
        .await
        .is("malformed");
    g.w.call(Method::PUT, &format!("/groups/{xid}/entries"), None)
        .await
        .is("malformed");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn first_boot_creates_the_key(pool: PgPool) {
    let dir = temp_dir("first-boot");
    let seed = [0x51u8; 32];
    let make = move || Some(seed);
    let source = witness::key_source(None, &dir, Some(&make)).unwrap();
    assert!(matches!(source, KeySource::Fresh { .. }));
    // Nothing is written before the register records the key.
    assert!(!dir.join(KEY_FILE).exists());
    let witness = Witness::mount(pool.clone(), source, None).await.unwrap();

    let file = dir.join(KEY_FILE);
    assert!(file.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert!(!witness.recovering().await.unwrap());
    let status = witness.status().await.unwrap();
    assert_eq!(status.recovering, Some(false));
    assert!(status.events.is_empty());

    // A founding entry that names it is settled.
    let named = identikey_group::build::Signer::from_seed(&seed).key();
    assert_eq!(witness.key(), &named);
    let roster = [
        identikey_group::scenarios::member(1, &["owner"]),
        identikey_group::scenarios::member(2, &["owner"]),
        identikey_group::scenarios::member(3, &["owner"]),
    ];
    let mut policy = identikey_group::scenarios::owners_policy(2);
    policy.witness = named.clone();
    let (signed, state) =
        identikey_group::scenarios::founding(&roster, &policy, SALT, 1, &[1, 2, 3]);
    let chain = Chain::start(&signed, state);
    let w = W::around(witness, pool.clone(), 0, Arc::new(AtomicU64::new(NOW)));
    let answer = w.settle(&chain.xid, &signed).await;
    answer.ok(200);
    assert!(is_receipt_of(&settled_in(&answer), &named, &chain.xid, 0));

    // The next boot loads the same key from the file and creates nothing.
    let never = || -> Option<[u8; 32]> { panic!("a second key was asked for") };
    let again = witness::key_source(None, &dir, Some(&never)).unwrap();
    assert!(matches!(again, KeySource::Loaded(s) if s == seed));
    let again = Witness::mount(pool, again, None).await.unwrap();
    assert!(!again.recovering().await.unwrap());

    // A subcommand never creates a key.
    let empty = temp_dir("no-key");
    assert!(matches!(
        witness::key_source(None, &empty, None),
        Err(KeyError::Missing)
    ));
    assert!(!empty.join(KEY_FILE).exists());
    assert!(matches!(
        witness::key_source(Some("abc"), &empty, None),
        Err(KeyError::BadEnv)
    ));
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(empty);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn a_key_the_register_does_not_know_starts_in_recovery(pool: PgPool) {
    let hex: String = [K; 32].iter().map(|b| format!("{b:02x}")).collect();
    let source =
        witness::key_source(Some(&hex), std::path::Path::new("/nonexistent"), None).unwrap();
    assert!(matches!(source, KeySource::Loaded(s) if s == [K; 32]));
    let w = W::loaded(pool, K, Arc::new(AtomicU64::new(NOW))).await;
    assert!(w.recovering().await);
    let status = w.witness.status().await.unwrap();
    assert_eq!(status.recovering, Some(true));
    assert_eq!(status.events.len(), 1);
    assert_eq!(
        (
            status.events[0].kind.as_str(),
            status.events[0].cause.as_str()
        ),
        ("started", "unknown-key")
    );

    let (signed, state) = founding_with(K, SALT);
    let chain = Chain::start(&signed, state);
    w.settle(&chain.xid, &signed).await.is("witness-recovering");
    assert!(!w.serves(&chain.xid).await);
    assert_eq!(w.witness.signatures_made(), 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn a_known_key_keeps_its_state_across_a_restart(pool: PgPool) {
    let mut g = Group::founded(pool).await;
    g.extend(1).await;
    let again = g.w.restart().await;
    assert!(!again.recovering().await);
    let (entry, _) = g.entry(2);
    let answer = again.settle(&g.xid(), &entry).await;
    answer.ok(200);
    assert!(is_receipt_of(
        &settled_in(&answer),
        &again.key(),
        &g.xid(),
        2
    ));
    // The restart recorded nothing.
    let events = again.witness.status().await.unwrap().events;
    assert_eq!(events.iter().filter(|e| e.kind == "started").count(), 1);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn another_key_under_an_existing_register(pool: PgPool) {
    let g = Group::founded(pool.clone()).await;
    let before = g.w.dump(&g.xid()).await;
    let other = Witness::mount(pool.clone(), KeySource::Loaded([WITNESS2; 32]), None).await;
    assert!(matches!(other, Err(MountError::AnotherKey)));
    // The refused boot left the register as it was, the other key unrecorded.
    assert_eq!(g.w.dump(&g.xid()).await, before);
    assert_eq!(key_rows(&pool).await, 1);
}
