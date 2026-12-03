//! The scenarios of the `group-registrar` delta that are not cases of
//! profile section 11: the flag, the limits, step precedence, the founding
//! pool, and the operator's prune. Real Postgres, an injected clock.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use common::*;
use dcbor::{CBOR, Map};
use identikey_group::{
    Member,
    build::SignedEntry,
    scenarios::{
        A, B, C, Chain, OWNER, SALT, STRANGER, WITNESS, founding, grant, key, member,
        owners_policy, signer, with_field,
    },
};
use identikey_groups::{
    registrar::{
        BASE_PATH, Clock, Config, FOUNDING_RETENTION_SECS, GROUP_LOCK_CLASS, PruneOutcome,
        flag_from_env, group_lock_id, off_router, prune_founding,
    },
    wire,
};
use sqlx::{PgPool, Postgres, Transaction};
use tower::ServiceExt;

/// Older than the prune's 30 days at `NOW`.
const OLD: u64 = NOW - 31 * DAY;

fn unreadable_entry(chain: &Chain, seeds: &[u8]) -> SignedEntry {
    let body = CBOR::from(Map::new()).to_cbor_data();
    let content = chain.content("group.future", body, A);
    seeds
        .iter()
        .fold(SignedEntry::new(content), |e, seed| e.sign(&signer(*seed)))
}

/// Hold a group's turn in a transaction of the test's own.
async fn hold(pool: &PgPool, xid: &[u8]) -> Transaction<'static, Postgres> {
    let xid: [u8; 32] = xid.try_into().unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock($1, $2)")
        .bind(GROUP_LOCK_CLASS)
        .bind(group_lock_id(&xid))
        .execute(&mut *tx)
        .await
        .unwrap();
    tx
}

async fn stored_at(pool: &PgPool, xid: &[u8; 32]) -> Option<i64> {
    sqlx::query_scalar("SELECT stored_at FROM group_registrar_proposals WHERE xid = $1")
        .bind(xid.as_slice())
        .fetch_optional(pool)
        .await
        .unwrap()
}

fn outcome_of(
    report: &[identikey_groups::registrar::Pruned],
    xid: &[u8; 32],
) -> Option<PruneOutcome> {
    report.iter().find(|p| &p.xid == xid).map(|p| p.outcome)
}

fn count(report: &[identikey_groups::registrar::Pruned], outcome: PruneOutcome) -> usize {
    report.iter().filter(|p| p.outcome == outcome).count()
}

// --- The flag and the mount -------------------------------------------------

#[test]
fn flag_values() {
    assert!(!flag_from_env(None).unwrap());
    assert!(flag_from_env(Some("1")).unwrap());
    for other in ["true", "0", "", " 1", "1 ", "yes", "on"] {
        assert!(flag_from_env(Some(other)).is_err(), "{other:?}");
    }
}

#[tokio::test]
async fn registrar_off_by_default() {
    // The off mount has no database at all, so no table can be touched.
    for path in [
        "",
        "/",
        "/service",
        "/groups/x",
        "/groups/x/proposals/y/signatures",
    ] {
        for method in ["GET", "POST", "DELETE"] {
            let request = Request::builder()
                .method(method)
                .uri(format!("{BASE_PATH}{path}"))
                .body(Body::empty())
                .unwrap();
            let response = off_router().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {path}");
        }
    }
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn service_map(pool: PgPool) {
    let t = T::new(pool.clone());
    let service = t.get("/service").await;
    service.ok(200);
    assert_eq!(service.text("profile").as_deref(), Some(wire::PROFILE));
    assert_eq!(service.get("roles"), Some(CBOR::from(vec!["registrar"])));
    assert!(service.get("witnesses").is_none());

    // A configured hint is carried, and changes nothing else.
    let hinted = T::with_config(
        pool,
        Config {
            witnesses: vec![(
                key(WITNESS),
                "https://witness.example/group-witness".to_owned(),
            )],
        },
    );
    let service = hinted.get("/service").await;
    service.ok(200);
    assert_eq!(service.len_of("witnesses"), 1);
    assert_eq!(service.get("roles"), Some(CBOR::from(vec!["registrar"])));
}

// --- Limits -----------------------------------------------------------------

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn body_over_the_limit(pool: PgPool) {
    let w = World::founded(pool, 2).await;
    let xid = b58(&w.xid());
    let (entry, _) = w.entry(1, &[A]);
    w.t.submit(&w.xid(), &entry).await.ok(201);
    let hash = b58(&entry.content.entry_hash());
    let before = w.t.snapshot(&w.xid(), &[entry.content.entry_hash()]).await;
    for path in [
        format!("/groups/{xid}/proposals"),
        format!("/groups/{xid}/proposals/{hash}/signatures"),
        format!("/groups/{xid}/entries"),
    ] {
        w.t.post(&path, vec![0u8; wire::MAX_REQUEST + 1])
            .await
            .refused(429, "limit");
        // A body of exactly the limit is read, and is not a request.
        w.t.post(&path, vec![0u8; wire::MAX_REQUEST])
            .await
            .refused(400, "malformed");
    }
    assert_eq!(
        w.t.snapshot(&w.xid(), &[entry.content.entry_hash()]).await,
        before
    );
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn too_many_proposals_at_the_tip(pool: PgPool) {
    let w = World::founded(pool, 2).await;
    let mut first = None;
    for n in 1..=64u8 {
        let (entry, _) = w.entry(n, &[A]);
        w.t.submit(&w.xid(), &entry).await.ok(201);
        first.get_or_insert(entry);
    }
    let (extra, _) = w.entry(65, &[A]);
    w.t.submit(&w.xid(), &extra).await.refused(429, "limit");
    assert_eq!(w.t.list(&w.xid()).await.len_of("proposals"), 64);
    w.t.view(&w.xid(), &extra.content.entry_hash())
        .await
        .refused(404, "unknown-proposal");

    // A merge into one of the 64 still succeeds, by either route.
    let first = first.unwrap();
    let merged =
        w.t.sign(
            &w.xid(),
            &first.content.entry_hash(),
            &key(B),
            signer(B).sign(&first.content.sign_digest()),
        )
        .await;
    merged.ok(200);
    assert_eq!(merged.len_of("keys"), 2);
    let merged =
        w.t.submit(&w.xid(), &first.sign(&signer(B)).sign(&signer(C)))
            .await;
    merged.ok(200);
    assert_eq!(merged.len_of("keys"), 3);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn rival_never_limited(pool: PgPool) {
    let mut w = World::founded(pool, 2).await;
    let at_founding = w.chain.clone();
    w.extend(100).await;
    for n in 1..=64u8 {
        let (entry, _) = w.entry(n, &[A]);
        w.t.submit(&w.xid(), &entry).await.ok(201);
    }
    let (extra, _) = w.entry(65, &[A]);
    w.t.submit(&w.xid(), &extra).await.refused(429, "limit");

    let (rival, _) = at_founding.delegate(grant(101), A, &[A, B]);
    let placed = w.t.deliver(&w.xid(), &settled(&w.xid(), &rival, 1)).await;
    placed.ok(201);
    assert_eq!(placed.text("placed").as_deref(), Some("rival"));
    // A settled entry at the tip is not limited either.
    w.extend(102).await;
    let log = w.t.log(&w.xid()).await;
    assert_eq!(log.len_of("entries"), 3);
    assert_eq!(log.len_of("rival"), 1);
}

// --- Step precedence --------------------------------------------------------

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn unreadable_decided_at_step_4(pool: PgPool) {
    let w = World::founded(pool, 2).await;
    let xid = w.xid();
    // Its signatures are also wrong: a stranger's, and one that does not verify.
    let by_stranger = unreadable_entry(&w.chain, &[STRANGER]);
    w.t.submit(&xid, &by_stranger)
        .await
        .refused(422, "unreadable");
    let unsigned = unreadable_entry(&w.chain, &[]);
    let mut bad = signer(A).sign(&unsigned.content.sign_digest());
    bad[3] ^= 1;
    w.t.submit(&xid, &unsigned.with_signature(bad, key(A)))
        .await
        .refused(422, "unreadable");
    // A key element that is not a `Key`.
    let signed = unreadable_entry(&w.chain, &[A, B]);
    let keys = vec![signed.keys()[0].to_cbor(), CBOR::from("not a key")];
    w.t.post(
        &format!("/groups/{}/proposals", b58(&xid)),
        proposal_with(signed.to_bytes(), keys),
    )
    .await
    .refused(422, "unreadable");
    assert_eq!(w.t.list(&xid).await.len_of("proposals"), 0);
    assert_eq!(w.t.log(&xid).await.len_of("entries"), 1);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn earlier_steps_win_over_unreadable(pool: PgPool) {
    let mut w = World::founded(pool, 2).await;
    let unreadable = unreadable_entry(&w.chain, &[A, B]);

    // Under an XID the registrar holds nothing for.
    let nothing = [8u8; 32];
    w.t.submit(&nothing, &unreadable)
        .await
        .refused(404, "unknown-group");
    // Under an XID with only a founding proposal.
    let (open, _) = founding_entry(2, salt(4), &[A]);
    let unfounded = open.content.xid();
    w.t.submit(&unfounded, &open).await.ok(201);
    w.t.submit(&unfounded, &unreadable)
        .await
        .refused(404, "not-founded");
    // With a parent that is not the tip.
    let tip = w.extend(1).await;
    let refused = w.t.submit(&w.xid(), &unreadable).await;
    refused.refused(409, "parent-not-tip");
    assert_eq!(refused.tip(), Some((1, tip.content.entry_hash())));

    // An unreadable founding entry under another XID.
    let roster = [
        member(A, &[OWNER]),
        member(B, &[OWNER]),
        member(C, &[OWNER]),
    ];
    let mut policy = owners_policy(2);
    policy.mech.settle = "registry-v1".into();
    let (founding_unreadable, _) = founding(&roster, &policy, SALT, A, &[A, B, C]);
    w.t.submit(&[7u8; 32], &founding_unreadable)
        .await
        .rejected("xid-mismatch");
    // Under its own XID it is unreadable, and nothing is stored for it.
    let own = founding_unreadable.content.xid();
    w.t.submit(&own, &founding_unreadable)
        .await
        .refused(422, "unreadable");
    w.t.group(&own).await.refused(404, "unknown-group");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn bad_key_element_waits_for_the_check(pool: PgPool) {
    let mut w = World::founded(pool, 2).await;
    let at_founding = w.chain.clone();
    let held = w.extend(1).await;
    let xid = w.xid();
    let bad_keys = |entry: &SignedEntry| vec![entry.keys()[0].to_cbor(), CBOR::from("not a key")];

    // A settled entry the registrar holds, delivered again.
    let again = settled(&xid, &held, 1);
    let body = with_field(&again.to_cbor(), "keys", Some(CBOR::from(bad_keys(&held))));
    let known =
        w.t.post(
            &format!("/groups/{}/entries", b58(&xid)),
            body.to_cbor_data(),
        )
        .await;
    known.ok(200);
    assert_eq!(known.text("placed").as_deref(), Some("known"));
    // And submitted as a proposal.
    let as_proposal =
        w.t.post(
            &format!("/groups/{}/proposals", b58(&xid)),
            proposal_with(held.to_bytes(), bad_keys(&held)),
        )
        .await;
    as_proposal.ok(200);
    assert_eq!(as_proposal.text("status").as_deref(), Some("settled"));

    // A readable entry with such an element and a stale parent.
    let (stale, _) = at_founding.delegate(grant(2), A, &[A, B]);
    let refused =
        w.t.post(
            &format!("/groups/{}/proposals", b58(&xid)),
            proposal_with(stale.to_bytes(), bad_keys(&stale)),
        )
        .await;
    refused.refused(409, "parent-not-tip");
    assert_eq!(refused.tip(), Some((1, held.content.entry_hash())));
    // At the tip, the element is a fault of the entry.
    let (fresh, _) = w.entry(3, &[A, B]);
    let rejected =
        w.t.post(
            &format!("/groups/{}/proposals", b58(&xid)),
            proposal_with(fresh.to_bytes(), bad_keys(&fresh)),
        )
        .await;
    rejected.refused(422, "entry-rejected");
    assert!(rejected.reason().is_some());
    assert_eq!(w.t.list(&xid).await.len_of("proposals"), 0);
}

/// A founding entry signed by its proposer alone, so close to 65,536 signed
/// bytes that one more signature passes it.
fn founding_near_the_size_limit() -> SignedEntry {
    const LIMIT: usize = 65_536;
    let full: Vec<String> = (0..64)
        .map(|i| format!("{i:02}-{}", "x".repeat(29)))
        .collect();
    let build = |members: u8, tail_full: usize, tail_len: usize| {
        let mut roster: Vec<Member> = vec![
            member(A, &[OWNER]),
            member(B, &[OWNER]),
            member(C, &[OWNER]),
        ];
        let all: Vec<&str> = full.iter().map(String::as_str).collect();
        for n in 0..members {
            roster.push(member(20 + n, &all));
        }
        let last = "z".repeat(tail_len);
        let mut tail: Vec<&str> = all[..tail_full].to_vec();
        tail.push(&last);
        roster.push(member(20 + members, &tail));
        founding(&roster, &owners_policy(2), SALT, A, &[A]).0
    };
    let size = |members, tail_full, tail_len| build(members, tail_full, tail_len).to_bytes().len();

    let mut members = 0u8;
    while size(members + 1, 0, 1) <= LIMIT {
        members += 1;
    }
    let mut tail_full = 0;
    while tail_full < 63 && size(members, tail_full + 1, 1) <= LIMIT {
        tail_full += 1;
    }
    let mut tail_len = 1;
    while tail_len < 32 && size(members, tail_full, tail_len + 1) <= LIMIT {
        tail_len += 1;
    }
    let entry = build(members, tail_full, tail_len);
    let len = entry.to_bytes().len();
    assert!(len <= LIMIT && len + 70 > LIMIT, "{len} bytes");
    entry
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn candidate_before_size(pool: PgPool) {
    let t = T::new(pool);
    let entry = founding_near_the_size_limit();
    let (xid, hash, digest) = (
        entry.content.xid(),
        entry.content.entry_hash(),
        entry.content.sign_digest(),
    );
    let stored = t.submit(&xid, &entry).await;
    stored.ok(201);
    assert_eq!(stored.text("status").as_deref(), Some("open"));
    let before = t.view(&xid, &hash).await;

    t.sign(&xid, &hash, &key(STRANGER), signer(STRANGER).sign(&digest))
        .await
        .rejected("signature-unattributable");
    t.sign(&xid, &hash, &key(B), signer(B).sign(&digest))
        .await
        .rejected("entry-too-large");
    assert_eq!(t.view(&xid, &hash).await, before);
}

// --- One at a time ----------------------------------------------------------

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn two_deliveries_at_once(pool: PgPool) {
    let w = World::founded(pool, 2).await;
    let xid = w.xid();
    let (one, _) = w.entry(1, &[A, B]);
    let (two, _) = w.entry(2, &[A, B]);
    let (one, two) = (w.settle(&one), w.settle(&two));
    let (first, second) = tokio::join!(w.t.deliver(&xid, &one), w.t.deliver(&xid, &two));
    first.ok(201);
    second.ok(201);
    let mut placed = vec![
        first.text("placed").unwrap(),
        second.text("placed").unwrap(),
    ];
    placed.sort();
    assert_eq!(placed, ["chain", "rival"]);
    let log = w.t.log(&xid).await;
    assert_eq!(log.len_of("entries"), 2);
    assert_eq!(log.len_of("rival"), 1);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn founding_pool_at_its_edge(pool: PgPool) {
    let t = T::new(pool);
    t.fill_founding_pool(0, 1_023, NOW).await;
    for round in 0..12u8 {
        let (one, _) = founding_entry(2, salt(2 * round), &[A]);
        let (two, _) = founding_entry(2, salt(2 * round + 1), &[A]);
        let (x1, x2) = (one.content.xid(), two.content.xid());
        let (first, second) = tokio::join!(t.submit(&x1, &one), t.submit(&x2, &two));
        let mut statuses = [first.status.as_u16(), second.status.as_u16()];
        statuses.sort_unstable();
        assert_eq!(statuses, [201, 429], "round {round}");
        let refused = if first.status.as_u16() == 429 {
            &first
        } else {
            &second
        };
        refused.refused(429, "limit");
        assert_eq!(t.founding_pool().await, 1_024);
        // Back to 1,023 for the next round.
        sqlx::query("DELETE FROM group_registrar_proposals WHERE xid = ANY($1)")
            .bind(vec![x1.to_vec(), x2.to_vec()])
            .execute(&t.pool)
            .await
            .unwrap();
        assert_eq!(t.founding_pool().await, 1_023);
    }
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn old_founding_proposal_on_the_request_path(pool: PgPool) {
    let t = T::new(pool);
    let (entry, _) = founding_entry(2, SALT, &[A]);
    let (xid, hash) = (entry.content.xid(), entry.content.entry_hash());
    t.set_clock(OLD);
    t.submit(&xid, &entry).await.ok(201);
    // More than 30 days later, with no maintenance run since.
    t.set_clock(NOW);
    let merged = t
        .sign(
            &xid,
            &hash,
            &key(B),
            signer(B).sign(&entry.content.sign_digest()),
        )
        .await;
    merged.ok(200);
    assert_eq!(merged.len_of("keys"), 2);
    let view = t.view(&xid, &hash).await;
    view.ok(200);
    assert_eq!(view, merged);
    assert_eq!(t.group(&xid).await.uint("proposals"), Some(1));
    assert_eq!(t.list(&xid).await.len_of("proposals"), 1);
    assert_eq!(t.founding_pool().await, 1);
    assert_eq!(
        stored_at(&t.pool, &xid).await,
        Some(i64::try_from(OLD).unwrap())
    );
    // It counts toward the limit: with 1,023 others the pool is full.
    t.fill_founding_pool(0, 1_023, NOW).await;
    let (other, _) = founding_entry(2, salt(1), &[A]);
    t.submit(&other.content.xid(), &other)
        .await
        .refused(429, "limit");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn pool_full_until_pruned(pool: PgPool) {
    let t = T::new(pool);
    t.fill_founding_pool(0, 1_000, NOW).await;
    t.fill_founding_pool(1_000, 24, OLD).await;
    let (entry, _) = founding_entry(2, SALT, &[A]);
    let xid = entry.content.xid();
    t.submit(&xid, &entry).await.refused(429, "limit");
    assert_eq!(t.founding_pool().await, 1_024);
    t.group(&xid).await.refused(404, "unknown-group");

    let report = prune_founding(&t.pool, &t.clock()).await.unwrap();
    assert_eq!(report.len(), 24);
    assert_eq!(count(&report, PruneOutcome::Deleted), 24);
    assert_eq!(t.founding_pool().await, 1_000);
    t.submit(&xid, &entry).await.ok(201);
}

// --- The prune --------------------------------------------------------------

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn age_at_the_edge(pool: PgPool) {
    let t = T::new(pool);
    let (older, _) = founding_entry(2, salt(1), &[A]);
    let (newer, _) = founding_entry(2, salt(2), &[A]);
    let (at_edge, _) = founding_entry(2, salt(3), &[A]);
    let (x_older, x_newer, x_edge) = (
        older.content.xid(),
        newer.content.xid(),
        at_edge.content.xid(),
    );
    t.set_clock(NOW - FOUNDING_RETENTION_SECS - 1);
    t.submit(&x_older, &older).await.ok(201);
    t.set_clock(NOW - FOUNDING_RETENTION_SECS);
    t.submit(&x_edge, &at_edge).await.ok(201);
    t.set_clock(NOW - FOUNDING_RETENTION_SECS + 1);
    t.submit(&x_newer, &newer).await.ok(201);
    t.set_clock(NOW);

    let report = prune_founding(&t.pool, &t.clock()).await.unwrap();
    assert_eq!(outcome_of(&report, &x_older), Some(PruneOutcome::Deleted));
    // Exactly 30 days is "at least 30 days".
    assert_eq!(outcome_of(&report, &x_edge), Some(PruneOutcome::Deleted));
    // The scan lists only rows old enough by its own reading, so a newer
    // row is held without a line of its own.
    assert_eq!(outcome_of(&report, &x_newer), None);
    t.group(&x_older).await.refused(404, "unknown-group");
    t.view(&x_newer, &newer.content.entry_hash()).await.ok(200);
    assert_eq!(t.founding_pool().await, 1);

    // One second later it is a candidate still under 30 days by the clock
    // read under its turn: reported too new, and held.
    let ticks = Arc::new(AtomicU64::new(0));
    let scripted: Clock = {
        let ticks = Arc::clone(&ticks);
        Arc::new(move || {
            if ticks.fetch_add(1, Ordering::SeqCst) == 0 {
                NOW + 1
            } else {
                NOW
            }
        })
    };
    let report = prune_founding(&t.pool, &scripted).await.unwrap();
    assert_eq!(outcome_of(&report, &x_newer), Some(PruneOutcome::TooNew));
    assert_eq!(t.founding_pool().await, 1);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn clock_moved_backwards_between_scan_and_lock(pool: PgPool) {
    let t = T::new(pool);
    let (entry, _) = founding_entry(2, SALT, &[A, B]);
    let (xid, hash) = (entry.content.xid(), entry.content.entry_hash());
    t.set_clock(OLD);
    t.submit(&xid, &entry).await.ok(201);
    t.set_clock(NOW);
    let before = (
        t.view(&xid, &hash).await,
        t.list(&xid).await,
        t.group(&xid).await,
        t.log(&xid).await,
    );

    // The scan reads `NOW`; every reading after it is ten days earlier.
    let reads = Arc::new(AtomicU64::new(0));
    let scripted: Clock = {
        let reads = Arc::clone(&reads);
        Arc::new(move || {
            if reads.fetch_add(1, Ordering::SeqCst) == 0 {
                NOW
            } else {
                NOW - 10 * DAY
            }
        })
    };
    let report = prune_founding(&t.pool, &scripted).await.unwrap();
    assert_eq!(outcome_of(&report, &xid), Some(PruneOutcome::TooNew));
    assert_eq!(
        reads.load(Ordering::SeqCst),
        2,
        "one reading under the turn"
    );
    let after = (
        t.view(&xid, &hash).await,
        t.list(&xid).await,
        t.group(&xid).await,
        t.log(&xid).await,
    );
    assert_eq!(after, before);
    assert_eq!(
        stored_at(&t.pool, &xid).await,
        Some(i64::try_from(OLD).unwrap())
    );
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn busy_group_skipped(pool: PgPool) {
    let t = T::new(pool);
    let (entry, _) = founding_entry(2, SALT, &[A]);
    let xid = entry.content.xid();
    t.set_clock(OLD);
    t.submit(&xid, &entry).await.ok(201);
    t.set_clock(NOW);

    let turn = hold(&t.pool, &xid).await;
    // It answers while the turn is held: it did not wait.
    let report = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        prune_founding(&t.pool, &t.clock()),
    )
    .await
    .expect("the prune does not wait for a busy turn")
    .unwrap();
    assert_eq!(outcome_of(&report, &xid), Some(PruneOutcome::Busy));
    assert_eq!(t.founding_pool().await, 1);
    turn.rollback().await.unwrap();

    let report = prune_founding(&t.pool, &t.clock()).await.unwrap();
    assert_eq!(outcome_of(&report, &xid), Some(PruneOutcome::Deleted));
    assert_eq!(t.founding_pool().await, 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn prune_and_a_signature_merge_race(pool: PgPool) {
    let t = T::new(pool);
    // The prune commits first.
    let (entry, _) = founding_entry(2, salt(1), &[A]);
    let (xid, hash, digest) = (
        entry.content.xid(),
        entry.content.entry_hash(),
        entry.content.sign_digest(),
    );
    t.set_clock(OLD);
    t.submit(&xid, &entry).await.ok(201);
    t.set_clock(NOW);
    let report = prune_founding(&t.pool, &t.clock()).await.unwrap();
    assert_eq!(outcome_of(&report, &xid), Some(PruneOutcome::Deleted));
    for seed in [B, C, B] {
        t.sign(&xid, &hash, &key(seed), signer(seed).sign(&digest))
            .await
            .refused(404, "unknown-proposal");
    }
    t.view(&xid, &hash).await.refused(404, "unknown-proposal");
    // Until a valid submission stores the proposal again.
    t.submit(&xid, &entry).await.ok(201);
    let merged = t.sign(&xid, &hash, &key(B), signer(B).sign(&digest)).await;
    merged.ok(200);
    assert_eq!(merged.len_of("keys"), 2);

    // The merge commits first.
    let (entry, _) = founding_entry(2, salt(2), &[A]);
    let (xid, hash, digest) = (
        entry.content.xid(),
        entry.content.entry_hash(),
        entry.content.sign_digest(),
    );
    t.set_clock(OLD);
    t.submit(&xid, &entry).await.ok(201);
    t.set_clock(NOW);
    let merged = t.sign(&xid, &hash, &key(B), signer(B).sign(&digest)).await;
    merged.ok(200);
    assert_eq!(merged.len_of("keys"), 2);
    assert_eq!(
        stored_at(&t.pool, &xid).await,
        Some(i64::try_from(OLD).unwrap())
    );
    let report = prune_founding(&t.pool, &t.clock()).await.unwrap();
    assert_eq!(outcome_of(&report, &xid), Some(PruneOutcome::Deleted));
    t.view(&xid, &hash).await.refused(404, "unknown-proposal");
    t.group(&xid).await.refused(404, "unknown-group");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn prune_and_a_settled_founding_delivery_race(pool: PgPool) {
    let t = T::new(pool);
    // The prune commits first.
    let (open, _) = founding_entry(2, salt(1), &[A]);
    let (whole, _) = founding_entry(2, salt(1), &[A, B, C]);
    let (xid, hash) = (whole.content.xid(), whole.content.entry_hash());
    t.set_clock(OLD);
    t.submit(&xid, &open).await.ok(201);
    t.set_clock(NOW);
    let report = prune_founding(&t.pool, &t.clock()).await.unwrap();
    assert_eq!(outcome_of(&report, &xid), Some(PruneOutcome::Deleted));
    let placed = t.deliver(&xid, &settled(&xid, &whole, 0)).await;
    placed.ok(201);
    assert_eq!(placed.text("placed").as_deref(), Some("chain"));
    assert_eq!(placed.tip(), Some((0, hash)));
    let view = t.view(&xid, &hash).await;
    assert_eq!(view.text("status").as_deref(), Some("settled"));

    // The delivery commits first.
    let (open, _) = founding_entry(2, salt(2), &[A]);
    let (whole, _) = founding_entry(2, salt(2), &[A, B, C]);
    let (xid, hash) = (whole.content.xid(), whole.content.entry_hash());
    t.set_clock(OLD);
    t.submit(&xid, &open).await.ok(201);
    t.set_clock(NOW);
    t.deliver(&xid, &settled(&xid, &whole, 0)).await.ok(201);
    assert_eq!(t.founding_pool().await, 0, "its proposal row went with it");
    let report = prune_founding(&t.pool, &t.clock()).await.unwrap();
    assert!(
        matches!(
            outcome_of(&report, &xid),
            None | Some(PruneOutcome::Settled | PruneOutcome::Gone)
        ),
        "{report:?}"
    );
    let view = t.view(&xid, &hash).await;
    assert_eq!(view.text("status").as_deref(), Some("settled"));
    assert_eq!(view.len_of("keys"), 3);
    assert_eq!(t.log(&xid).await.len_of("entries"), 1);

    // A proposal row left beside a settled founding entry is reported
    // settled, and the settled entry is not touched.
    sqlx::query(
        "INSERT INTO group_registrar_proposals
             (xid, entry_hash, seq, parent, op, keys, approved, exp, stored_at)
         VALUES ($1, $2, 0, NULL, '\\x00', '\\x80', false, NULL, $3)",
    )
    .bind(xid.as_slice())
    .bind(hash.as_slice())
    .bind(i64::try_from(OLD).unwrap())
    .execute(&t.pool)
    .await
    .unwrap();
    let report = prune_founding(&t.pool, &t.clock()).await.unwrap();
    assert_eq!(outcome_of(&report, &xid), Some(PruneOutcome::Settled));
    assert_eq!(t.log(&xid).await.len_of("entries"), 1);
    assert_eq!(t.view(&xid, &hash).await, view);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn prune_and_a_resubmission_race(pool: PgPool) {
    let t = T::new(pool);
    let old = i64::try_from(OLD).unwrap();
    let now = i64::try_from(NOW).unwrap();

    // The prune commits first.
    let (held, _) = founding_entry(2, salt(1), &[A, B]);
    let (again, _) = founding_entry(2, salt(1), &[A, C]);
    let (xid, hash) = (held.content.xid(), held.content.entry_hash());
    t.set_clock(OLD);
    t.submit(&xid, &held).await.ok(201);
    t.set_clock(NOW);
    let report = prune_founding(&t.pool, &t.clock()).await.unwrap();
    assert_eq!(outcome_of(&report, &xid), Some(PruneOutcome::Deleted));
    let fresh = t.submit(&xid, &again).await;
    fresh.ok(201);
    assert_eq!(fresh.len_of("keys"), 2);
    assert_eq!(
        fresh.get("op"),
        Some(CBOR::to_byte_string(again.to_bytes())),
        "signed by A and C, without B"
    );
    assert_eq!(stored_at(&t.pool, &xid).await, Some(now));
    // Having committed, the prune does not touch it.
    let report = prune_founding(&t.pool, &t.clock()).await.unwrap();
    assert_eq!(outcome_of(&report, &xid), None);
    assert_eq!(t.view(&xid, &hash).await.body, fresh.body);

    // The submission commits first.
    let (held, _) = founding_entry(2, salt(2), &[A, B]);
    let (again, _) = founding_entry(2, salt(2), &[A, C]);
    let (all, _) = founding_entry(2, salt(2), &[A, B, C]);
    let (xid, hash) = (held.content.xid(), held.content.entry_hash());
    t.set_clock(OLD);
    t.submit(&xid, &held).await.ok(201);
    t.set_clock(NOW);
    let merged = t.submit(&xid, &again).await;
    merged.ok(200);
    assert_eq!(merged.len_of("keys"), 3);
    assert_eq!(merged.get("op"), Some(CBOR::to_byte_string(all.to_bytes())));
    assert_eq!(
        stored_at(&t.pool, &xid).await,
        Some(old),
        "`stored_at` unchanged"
    );
    let report = prune_founding(&t.pool, &t.clock()).await.unwrap();
    assert_eq!(outcome_of(&report, &xid), Some(PruneOutcome::Deleted));
    t.view(&xid, &hash).await.refused(404, "unknown-proposal");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn pool_at_the_cap_before_and_after_a_prune(pool: PgPool) {
    let t = T::new(pool);
    t.fill_founding_pool(0, 1_021, NOW).await;
    t.fill_founding_pool(1_021, 3, OLD).await;
    let old: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT xid FROM group_registrar_proposals WHERE stored_at = $1 ORDER BY xid",
    )
    .bind(i64::try_from(OLD).unwrap())
    .fetch_all(&t.pool)
    .await
    .unwrap();
    assert_eq!(old.len(), 3);
    let (before, _) = founding_entry(2, salt(9), &[A]);
    t.submit(&before.content.xid(), &before)
        .await
        .refused(429, "limit");

    let turn = hold(&t.pool, &old[0]).await;
    let report = prune_founding(&t.pool, &t.clock()).await.unwrap();
    turn.rollback().await.unwrap();
    assert_eq!(report.len(), 3);
    assert_eq!(count(&report, PruneOutcome::Deleted), 2);
    assert_eq!(count(&report, PruneOutcome::Busy), 1);
    let busy: [u8; 32] = old[0].as_slice().try_into().unwrap();
    assert_eq!(outcome_of(&report, &busy), Some(PruneOutcome::Busy));
    assert_eq!(t.founding_pool().await, 1_022);

    for n in 1..=2u8 {
        let (entry, _) = founding_entry(2, salt(n), &[A]);
        t.submit(&entry.content.xid(), &entry).await.ok(201);
    }
    let (third, _) = founding_entry(2, salt(3), &[A]);
    t.submit(&third.content.xid(), &third)
        .await
        .refused(429, "limit");
    assert_eq!(t.founding_pool().await, 1_024);
}
