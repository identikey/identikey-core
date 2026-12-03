//! The registrar cases of `identikey-group-service-v1` section 11, each
//! under its name, over HTTP to the router against real Postgres.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use axum::http::Method;
use common::*;
use dcbor::{CBOR, Map};
use identikey_group::{
    Reason, Verdict,
    build::{self, SignedEntry},
    scenarios::{
        A, B, C, Chain, EXIT, EXP, SALT, STRANGER, WITNESS2, grant, key, owners_policy,
        second_signature, signer,
    },
    settle::By,
    verify::{Input, verify},
};
use identikey_groups::wire;
use sqlx::PgPool;

/// What a verifier with no record makes of the registrar's bundle.
fn verdict(xid: [u8; 32], bundle: &[u8]) -> identikey_group::Outcome {
    verify(&Input {
        xid,
        bundle,
        stored: None,
        now: NOW,
        nonce: None,
        grant: None,
        cap: None,
    })
}

/// An entry of a kind the verifier does not implement, at the chain's tip,
/// proposed by A and signed by these seeds.
fn unreadable_entry(chain: &Chain, seeds: &[u8]) -> SignedEntry {
    let body = CBOR::from(Map::new()).to_cbor_data();
    let content = chain.content("group.future", body, A);
    seeds
        .iter()
        .fold(SignedEntry::new(content), |e, seed| e.sign(&signer(*seed)))
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn path_forms(pool: PgPool) {
    let w = World::founded(pool, 2).await;
    let xid = b58(&w.xid());
    let short = bs58::encode([7u8; 31]).into_string();
    let long = bs58::encode([7u8; 33]).into_string();
    for bad in ["not-base58", "0OIl", short.as_str(), long.as_str()] {
        w.t.get(&format!("/groups/{bad}"))
            .await
            .refused(400, "malformed");
        w.t.get(&format!("/groups/{bad}/log"))
            .await
            .refused(400, "malformed");
        w.t.get(&format!("/groups/{xid}/proposals/{bad}"))
            .await
            .refused(400, "malformed");
        w.t.post(&format!("/groups/{xid}/proposals/{bad}/signatures"), vec![])
            .await
            .refused(400, "malformed");
    }
    // A path or method that is not a registrar route.
    for (method, path) in [
        (Method::GET, "/nothing".to_owned()),
        (Method::GET, "/service/".to_owned()),
        (Method::POST, "/service".to_owned()),
        (Method::DELETE, format!("/groups/{xid}")),
        (Method::GET, format!("/groups/{xid}/entries")),
        (Method::GET, format!("/groups/{xid}/settle")),
        (Method::GET, "".to_owned()),
        (Method::GET, "/".to_owned()),
    ] {
        w.t.call(method, &path, None)
            .await
            .refused(400, "malformed");
    }
    // The registrar has no route with a sequence; the shared parser the
    // witness will use refuses a leading zero the same way.
    assert_eq!(wire::seq_from_path("01"), None);
    assert_eq!(wire::seq_from_path("0"), Some(0));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn request_closed(pool: PgPool) {
    let w = World::founded(pool, 2).await;
    let (entry, _) = w.entry(1, &[A]);
    let mut m = Map::new();
    m.insert("op", CBOR::to_byte_string(entry.to_bytes()));
    m.insert("keys", CBOR::from(vec![key(A).to_cbor()]));
    m.insert("note", "hello");
    w.t.post(
        &format!("/groups/{}/proposals", b58(&w.xid())),
        CBOR::from(m).to_cbor_data(),
    )
    .await
    .refused(400, "malformed");
    assert_eq!(w.t.list(&w.xid()).await.len_of("proposals"), 0);

    // Not deterministic CBOR, and not the shape the route takes.
    for body in [vec![], vec![0xff], vec![0x18, 0x00], vec![0x01]] {
        w.t.post(
            &format!("/groups/{}/proposals", b58(&w.xid())),
            body.clone(),
        )
        .await
        .refused(400, "malformed");
        w.t.post(&format!("/groups/{}/entries", b58(&w.xid())), body)
            .await
            .refused(400, "malformed");
    }
    // An empty `keys` is a fault of the container.
    w.t.post(
        &format!("/groups/{}/proposals", b58(&w.xid())),
        proposal_with(entry.to_bytes(), vec![]),
    )
    .await
    .refused(400, "malformed");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn log_chain_and_rivals(pool: PgPool) {
    let mut w = World::founded(pool, 2).await;
    let (other, _) = w.entry(2, &[A, B]);
    let rival = w.settle(&other);
    w.extend(1).await;
    let placed = w.t.deliver(&w.xid(), &rival).await;
    placed.ok(201);
    assert_eq!(placed.text("placed").as_deref(), Some("rival"));
    assert_eq!(placed.tip().map(|t| t.0), Some(1), "the tip does not move");

    let log = w.t.log(&w.xid()).await;
    log.ok(200);
    assert_eq!(log.len_of("entries"), 2);
    assert_eq!(log.len_of("rival"), 1);
    assert!(matches!(
        verdict(w.xid(), &log.body).verdict,
        Verdict::Conflict(c) if c.seq == 1
    ));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn log_no_proposals(pool: PgPool) {
    let w = World::founded(pool, 2).await;
    let (entry, _) = w.entry(1, &[A, B]);
    let stored = w.t.submit(&w.xid(), &entry).await;
    stored.ok(201);
    assert_eq!(stored.text("status").as_deref(), Some("approved"));
    let log = w.t.log(&w.xid()).await;
    assert_eq!(log.len_of("entries"), 1);
    assert!(log.get("rival").is_none());
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn log_head_over_tip_only(pool: PgPool) {
    // This registrar is never given a head and never attaches one, so no
    // bundle carries a head, over the tip or over an earlier entry.
    let mut w = World::founded(pool, 2).await;
    assert!(w.t.log(&w.xid()).await.get("head").is_none());
    w.extend(1).await;
    w.extend(2).await;
    let log = w.t.log(&w.xid()).await;
    assert!(log.get("head").is_none());
    assert_eq!(log.uint("v"), Some(1));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn proposal_open(pool: PgPool) {
    let w = World::founded(pool, 2).await;
    let (entry, _) = w.entry(1, &[A]);
    let stored = w.t.submit(&w.xid(), &entry).await;
    stored.ok(201);
    assert_eq!(stored.text("status").as_deref(), Some("open"));
    assert_eq!(stored.uint("seq"), Some(1));
    assert_eq!(stored.uint("exp"), Some(EXP));
    assert_eq!(stored.len_of("keys"), 1);
    assert_eq!(w.t.group(&w.xid()).await.uint("proposals"), Some(1));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn proposal_not_member(pool: PgPool) {
    let w = World::founded(pool, 2).await;
    let (entry, _) = w.chain.delegate(grant(1), STRANGER, &[STRANGER]);
    let refused = w.t.submit(&w.xid(), &entry).await;
    refused.refused(422, "entry-rejected");
    assert!(refused.reason().is_some(), "the verifier's reason is given");
    assert_eq!(w.t.list(&w.xid()).await.len_of("proposals"), 0);
    w.t.view(&w.xid(), &entry.content.entry_hash())
        .await
        .refused(404, "unknown-proposal");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn proposal_stale_parent(pool: PgPool) {
    let mut w = World::founded(pool, 2).await;
    let (stale, _) = w.entry(2, &[A, B]);
    let tip = w.extend(1).await;
    let refused = w.t.submit(&w.xid(), &stale).await;
    refused.refused(409, "parent-not-tip");
    assert_eq!(refused.tip(), Some((1, tip.content.entry_hash())));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn proposal_twice(pool: PgPool) {
    let w = World::founded(pool, 2).await;
    let (entry, _) = w.entry(1, &[A]);
    let first = w.t.submit(&w.xid(), &entry).await;
    first.ok(201);
    let second = w.t.submit(&w.xid(), &entry).await;
    second.ok(200);
    assert_eq!(first.body, second.body);
    assert_eq!(w.t.list(&w.xid()).await.len_of("proposals"), 1);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn proposal_merge(pool: PgPool) {
    let w = World::founded(pool, 3).await;
    let (unsigned, _) = w.entry(1, &[]);
    w.t.submit(&w.xid(), &unsigned.clone().sign(&signer(A)))
        .await
        .ok(201);
    let both = unsigned.sign(&signer(A)).sign(&signer(B));
    let merged = w.t.submit(&w.xid(), &both).await;
    merged.ok(200);
    assert_eq!(merged.len_of("keys"), 2);
    assert_eq!(
        merged.get("op"),
        Some(CBOR::to_byte_string(both.to_bytes()))
    );
    assert_eq!(w.t.list(&w.xid()).await.len_of("proposals"), 1);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn proposal_without_proposer(pool: PgPool) {
    let w = World::founded(pool, 3).await;
    let (unsigned, _) = w.entry(1, &[]);
    let hash = unsigned.content.entry_hash();
    w.t.submit(&w.xid(), &unsigned.clone().sign(&signer(A)))
        .await
        .ok(201);
    let before = w.t.view(&w.xid(), &hash).await;
    w.t.submit(&w.xid(), &unsigned.sign(&signer(B)))
        .await
        .rejected("actor-not-signer");
    assert_eq!(w.t.view(&w.xid(), &hash).await, before);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn proposal_merge_atomic(pool: PgPool) {
    let w = World::founded(pool, 3).await;
    let (unsigned, _) = w.entry(1, &[]);
    let hash = unsigned.content.entry_hash();
    let digest = unsigned.content.sign_digest();
    let stored = unsigned.clone().sign(&signer(A)).sign(&signer(C));
    w.t.submit(&w.xid(), &stored).await.ok(201);
    let before = w.t.view(&w.xid(), &hash).await;
    assert_eq!(before.len_of("keys"), 2);

    // The proposer's signature as stored, one new valid signature, and a
    // different valid signature by the third key.
    let submission = unsigned
        .sign(&signer(A))
        .sign(&signer(B))
        .with_signature(second_signature(C, &digest), key(C));
    w.t.submit(&w.xid(), &submission)
        .await
        .refused(409, "key-signed");
    assert_eq!(w.t.view(&w.xid(), &hash).await, before, "nothing is merged");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn proposal_status_order(pool: PgPool) {
    let mut w = World::founded(pool, 2).await;
    let (entry, _) = w.entry(2, &[A]);
    w.t.submit(&w.xid(), &entry).await.ok(201);
    w.extend(1).await;
    w.t.set_clock(EXP + 1);
    let view = w.t.view(&w.xid(), &entry.content.entry_hash()).await;
    view.ok(200);
    assert_eq!(view.text("status").as_deref(), Some("superseded"));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn signature_reveals_fault(pool: PgPool) {
    let w = World::founded(pool, 2).await;
    let (mut body, _) = w.chain.grant_body(grant(1), true);
    body.state = [0u8; 32];
    let content = build::delegate(&body, signer(A).public(), w.chain.last, w.chain.hlc());
    let hash = content.entry_hash();
    let digest = content.sign_digest();
    let stored =
        w.t.submit(&w.xid(), &SignedEntry::new(content).sign(&signer(A)))
            .await;
    stored.ok(201);
    assert_eq!(stored.text("status").as_deref(), Some("open"));
    let before = w.t.view(&w.xid(), &hash).await;

    w.t.sign(&w.xid(), &hash, &key(B), signer(B).sign(&digest))
        .await
        .rejected("state-digest-mismatch");
    assert_eq!(w.t.view(&w.xid(), &hash).await, before);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn proposal_repeat_after_settle(pool: PgPool) {
    let mut w = World::founded(pool, 2).await;
    let (entry, state) = w.entry(1, &[A, B]);
    let hash = entry.content.entry_hash();
    let c_signs = signer(C).sign(&entry.content.sign_digest());
    w.t.submit(&w.xid(), &entry).await.ok(201);
    w.t.deliver(&w.xid(), &w.settle(&entry)).await.ok(201);
    w.chain = w.chain.clone().then((entry.clone(), state));

    let settled_view = w.t.view(&w.xid(), &hash).await;
    assert_eq!(settled_view.text("status").as_deref(), Some("settled"));
    async fn again(w: &World, entry: &SignedEntry, hash: [u8; 32], c_signs: [u8; 64]) {
        let by_submit = w.t.submit(&w.xid(), entry).await;
        by_submit.ok(200);
        assert_eq!(by_submit.text("status").as_deref(), Some("settled"));
        let by_signature = w.t.sign(&w.xid(), &hash, &key(C), c_signs).await;
        by_signature.ok(200);
        assert_eq!(by_signature.text("status").as_deref(), Some("settled"));
        assert_eq!(by_signature.len_of("keys"), 2, "nothing is added");
        assert_eq!(by_submit, by_signature);
    }
    // Right away, when its parent is no longer the tip.
    again(&w, &entry, hash, c_signs).await;
    // After the chain has grown by three more entries.
    for n in 2..5 {
        w.extend(n).await;
    }
    again(&w, &entry, hash, c_signs).await;
    // After its `exp` has passed.
    w.t.set_clock(EXP + 1);
    again(&w, &entry, hash, c_signs).await;
    assert_eq!(w.t.view(&w.xid(), &hash).await, settled_view);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn proposal_settled_never_held(pool: PgPool) {
    let mut w = World::founded(pool, 2).await;
    let entry = w.extend(1).await;
    for answer in [
        w.t.submit(&w.xid(), &entry).await,
        w.t.view(&w.xid(), &entry.content.entry_hash()).await,
    ] {
        answer.ok(200);
        assert_eq!(answer.text("status").as_deref(), Some("settled"));
        assert_eq!(answer.uint("seq"), Some(1));
    }
    // The founding entry too: its view has no `exp`.
    let founding = w.t.view(&w.xid(), &w.founding.content.entry_hash()).await;
    assert_eq!(founding.text("status").as_deref(), Some("settled"));
    assert!(founding.get("exp").is_none());
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn proposal_other_at_settled_sequence(pool: PgPool) {
    let mut w = World::founded(pool, 2).await;
    let (other, _) = w.entry(2, &[A]);
    w.extend(1).await;
    let refused = w.t.submit(&w.xid(), &other).await;
    refused.refused(409, "parent-not-tip");
    assert_eq!(refused.tip().map(|t| t.0), Some(1));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn proposal_two_at_sequence(pool: PgPool) {
    let w = World::founded(pool, 2).await;
    let (one, _) = w.entry(1, &[A]);
    let (two, _) = w.entry(2, &[A]);
    w.t.submit(&w.xid(), &one).await.ok(201);
    w.t.submit(&w.xid(), &two).await.ok(201);
    let list = w.t.list(&w.xid()).await;
    list.ok(200);
    assert_eq!(list.tip().map(|t| t.0), Some(0));
    let hashes: Vec<Vec<u8>> = list
        .get("proposals")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            field(v, "entry")
                .unwrap()
                .as_byte_string()
                .unwrap()
                .to_vec()
        })
        .collect();
    let mut expected = vec![
        one.content.entry_hash().to_vec(),
        two.content.entry_hash().to_vec(),
    ];
    expected.sort();
    assert_eq!(hashes, expected, "both listed, ordered by entry hash");
    assert_eq!(w.t.group(&w.xid()).await.uint("proposals"), Some(2));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn proposal_expired(pool: PgPool) {
    let w = World::founded(pool, 2).await;
    let (entry, _) = w.entry(1, &[A, B]);
    w.t.set_clock(EXP + 1);
    w.t.submit(&w.xid(), &entry).await.refused(422, "expired");
    assert_eq!(w.t.list(&w.xid()).await.len_of("proposals"), 0);
    // `exp` equal to the clock is not earlier than it.
    w.t.set_clock(EXP);
    w.t.submit(&w.xid(), &entry).await.ok(201);
    // Once held, it expires: the single route says so, the list drops it,
    // and a signature is refused.
    w.t.set_clock(EXP + 1);
    let hash = entry.content.entry_hash();
    assert_eq!(
        w.t.view(&w.xid(), &hash).await.text("status").as_deref(),
        Some("expired")
    );
    assert_eq!(w.t.list(&w.xid()).await.len_of("proposals"), 0);
    w.t.sign(
        &w.xid(),
        &hash,
        &key(C),
        signer(C).sign(&entry.content.sign_digest()),
    )
    .await
    .refused(422, "expired");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn proposal_unreadable(pool: PgPool) {
    let w = World::founded(pool, 2).await;
    let entry = unreadable_entry(&w.chain, &[A, B]);
    w.t.submit(&w.xid(), &entry)
        .await
        .refused(422, "unreadable");
    assert_eq!(w.t.list(&w.xid()).await.len_of("proposals"), 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn founding_proposal(pool: PgPool) {
    let t = T::new(pool);
    // Signed only by its proposer, one of its three roster keys.
    let (entry, _) = founding_entry(2, SALT, &[A]);
    let xid = entry.content.xid();
    let stored = t.submit(&xid, &entry).await;
    stored.ok(201);
    assert_eq!(stored.text("status").as_deref(), Some("open"));
    assert_eq!(stored.uint("seq"), Some(0));
    assert!(stored.get("exp").is_none());

    t.log(&xid).await.refused(404, "not-founded");
    let group = t.group(&xid).await;
    group.ok(200);
    assert!(group.tip().is_none());
    assert_eq!(group.uint("proposals"), Some(1));
    let list = t.list(&xid).await;
    assert!(list.tip().is_none());
    assert_eq!(list.len_of("proposals"), 1);

    // One roster key that is not the proposer's does not found a proposal.
    let (other, _) = founding_entry(2, salt(9), &[B]);
    t.submit(&other.content.xid(), &other)
        .await
        .rejected("actor-not-signer");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn founding_wrong_xid(pool: PgPool) {
    let t = T::new(pool);
    let (entry, _) = founding_entry(2, SALT, &[A, B, C]);
    let other = [9u8; 32];
    t.submit(&other, &entry).await.rejected("xid-mismatch");
    t.deliver(&other, &settled(&other, &entry, 0))
        .await
        .rejected("xid-mismatch");
    t.group(&other).await.refused(404, "unknown-group");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn founding_delivered(pool: PgPool) {
    let t = T::new(pool);
    // To a registrar that holds nothing for the XID.
    let (entry, _) = founding_entry(2, SALT, &[A, B, C]);
    let xid = entry.content.xid();
    let placed = t.deliver(&xid, &settled(&xid, &entry, 0)).await;
    placed.ok(201);
    assert_eq!(placed.text("placed").as_deref(), Some("chain"));
    assert_eq!(placed.tip(), Some((0, entry.content.entry_hash())));

    // To one that holds the founding proposal, which becomes `settled`.
    let (open, _) = founding_entry(2, salt(2), &[A]);
    let (whole, _) = founding_entry(2, salt(2), &[A, B, C]);
    let xid = whole.content.xid();
    t.submit(&xid, &open).await.ok(201);
    assert_eq!(t.founding_pool().await, 1);
    let placed = t.deliver(&xid, &settled(&xid, &whole, 0)).await;
    placed.ok(201);
    assert_eq!(placed.text("placed").as_deref(), Some("chain"));
    assert_eq!(placed.tip(), Some((0, whole.content.entry_hash())));
    let view = t.view(&xid, &whole.content.entry_hash()).await;
    assert_eq!(view.text("status").as_deref(), Some("settled"));
    assert_eq!(view.len_of("keys"), 3);
    assert_eq!(
        t.founding_pool().await,
        0,
        "it no longer counts toward the pool"
    );
    assert_eq!(t.list(&xid).await.len_of("proposals"), 0);
    t.log(&xid).await.ok(200);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn group_unknown(pool: PgPool) {
    let t = T::new(pool);
    let (founding, state) = founding_entry(2, SALT, &[A, B, C]);
    let chain = Chain::start(&founding, state);
    let xid = chain.xid;
    let (entry, _) = chain.delegate(grant(1), A, &[A, B]);
    let hash = entry.content.entry_hash();

    t.group(&xid).await.refused(404, "unknown-group");
    t.log(&xid).await.refused(404, "unknown-group");
    t.list(&xid).await.refused(404, "unknown-group");
    t.submit(&xid, &entry).await.refused(404, "unknown-group");
    t.view(&xid, &hash).await.refused(404, "unknown-proposal");
    t.sign(
        &xid,
        &hash,
        &key(B),
        signer(B).sign(&entry.content.sign_digest()),
    )
    .await
    .refused(404, "unknown-proposal");
    let delivered = t.deliver(&xid, &settled(&xid, &entry, 1)).await;
    delivered.refused(409, "parent-unknown");
    assert!(delivered.get("tip").is_none());
    // None of that made the group known.
    t.group(&xid).await.refused(404, "unknown-group");
}

/// An open proposal at the tip that needs one more owner.
async fn open_proposal(w: &World) -> (SignedEntry, [u8; 32], [u8; 32]) {
    let (entry, _) = w.entry(1, &[A]);
    w.t.submit(&w.xid(), &entry).await.ok(201);
    let (hash, digest) = (entry.content.entry_hash(), entry.content.sign_digest());
    (entry, hash, digest)
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn signature_added(pool: PgPool) {
    let w = World::founded(pool, 2).await;
    let (entry, hash, digest) = open_proposal(&w).await;
    let added =
        w.t.sign(&w.xid(), &hash, &key(B), signer(B).sign(&digest))
            .await;
    added.ok(200);
    assert_eq!(added.text("status").as_deref(), Some("approved"));
    assert_eq!(added.len_of("keys"), 2);
    // What it holds is the entry a client would build with both signatures.
    let both = entry.sign(&signer(B));
    assert_eq!(added.get("op"), Some(CBOR::to_byte_string(both.to_bytes())));
    assert_eq!(
        added.get("keys"),
        Some(CBOR::from(
            both.keys().iter().map(|k| k.to_cbor()).collect::<Vec<_>>()
        ))
    );
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn signature_twice(pool: PgPool) {
    let w = World::founded(pool, 2).await;
    let (_, hash, digest) = open_proposal(&w).await;
    let sig = signer(B).sign(&digest);
    let first = w.t.sign(&w.xid(), &hash, &key(B), sig).await;
    let second = w.t.sign(&w.xid(), &hash, &key(B), sig).await;
    second.ok(200);
    assert_eq!(first, second);
    assert_eq!(second.len_of("keys"), 2);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn signature_other_by_key(pool: PgPool) {
    let w = World::founded(pool, 2).await;
    let (_, hash, digest) = open_proposal(&w).await;
    w.t.sign(&w.xid(), &hash, &key(B), signer(B).sign(&digest))
        .await
        .ok(200);
    let before = w.t.view(&w.xid(), &hash).await;
    w.t.sign(&w.xid(), &hash, &key(B), second_signature(B, &digest))
        .await
        .refused(409, "key-signed");
    w.t.sign(&w.xid(), &hash, &key(A), second_signature(A, &digest))
        .await
        .refused(409, "key-signed");
    assert_eq!(w.t.view(&w.xid(), &hash).await, before);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn signature_invalid(pool: PgPool) {
    let w = World::founded(pool, 2).await;
    let (_, hash, digest) = open_proposal(&w).await;
    let before = w.t.view(&w.xid(), &hash).await;
    let mut sig = signer(B).sign(&digest);
    sig[5] ^= 1;
    w.t.sign(&w.xid(), &hash, &key(B), sig)
        .await
        .rejected("signature-invalid");
    // A signature that is not 64 bytes is not a `Signature` at all.
    let mut m = Map::new();
    m.insert("key", key(B).to_cbor());
    m.insert("sig", CBOR::to_byte_string([0u8; 63]));
    w.t.post(
        &format!(
            "/groups/{}/proposals/{}/signatures",
            b58(&w.xid()),
            b58(&hash)
        ),
        CBOR::from(m).to_cbor_data(),
    )
    .await
    .refused(400, "malformed");
    assert_eq!(w.t.view(&w.xid(), &hash).await, before);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn signature_stranger(pool: PgPool) {
    let w = World::founded(pool, 2).await;
    let (_, hash, digest) = open_proposal(&w).await;
    let before = w.t.view(&w.xid(), &hash).await;
    w.t.sign(
        &w.xid(),
        &hash,
        &key(STRANGER),
        signer(STRANGER).sign(&digest),
    )
    .await
    .rejected("signature-unattributable");
    assert_eq!(w.t.view(&w.xid(), &hash).await, before);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn entry_extends(pool: PgPool) {
    let w = World::founded(pool, 2).await;
    let (one, _) = w.entry(1, &[A, B]);
    let (two, _) = w.entry(2, &[A, B]);
    w.t.submit(&w.xid(), &one).await.ok(201);
    w.t.submit(&w.xid(), &two).await.ok(201);

    let placed = w.t.deliver(&w.xid(), &w.settle(&one)).await;
    placed.ok(201);
    assert_eq!(placed.text("placed").as_deref(), Some("chain"));
    assert_eq!(placed.tip(), Some((1, one.content.entry_hash())));

    let settled = w.t.view(&w.xid(), &one.content.entry_hash()).await;
    assert_eq!(settled.text("status").as_deref(), Some("settled"));
    let other = w.t.view(&w.xid(), &two.content.entry_hash()).await;
    assert_eq!(other.text("status").as_deref(), Some("superseded"));
    let list = w.t.list(&w.xid()).await;
    assert_eq!(list.len_of("proposals"), 0);
    assert_eq!(list.tip(), Some((1, one.content.entry_hash())));
    // A superseded proposal is refused at the parent, with the tip.
    let refused =
        w.t.sign(
            &w.xid(),
            &two.content.entry_hash(),
            &key(C),
            signer(C).sign(&two.content.sign_digest()),
        )
        .await;
    refused.refused(409, "parent-not-tip");
    assert_eq!(refused.tip(), Some((1, one.content.entry_hash())));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn entry_twice(pool: PgPool) {
    let w = World::founded(pool, 2).await;
    let (entry, _) = w.entry(1, &[A, B]);
    let settled = w.settle(&entry);
    w.t.deliver(&w.xid(), &settled).await.ok(201);
    let again = w.t.deliver(&w.xid(), &settled).await;
    again.ok(200);
    assert_eq!(again.text("placed").as_deref(), Some("known"));
    assert_eq!(again.tip(), Some((1, entry.content.entry_hash())));
    // The request's receipt is not checked: the entry is already held.
    let other_receipt = build::settled(
        &entry,
        &signer(STRANGER),
        By::Witness,
        &w.xid(),
        1,
        RECEIPT_TIME,
    );
    let known = w.t.deliver(&w.xid(), &other_receipt).await;
    known.ok(200);
    assert_eq!(known.text("placed").as_deref(), Some("known"));
    assert_eq!(w.t.log(&w.xid()).await.len_of("entries"), 2);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn entry_rival(pool: PgPool) {
    let mut w = World::founded(pool, 2).await;
    let (other, _) = w.entry(2, &[A, B]);
    let rival = w.settle(&other);
    w.extend(1).await;
    let placed = w.t.deliver(&w.xid(), &rival).await;
    placed.ok(201);
    assert_eq!(placed.text("placed").as_deref(), Some("rival"));
    // Every later bundle carries it.
    w.extend(3).await;
    w.extend(4).await;
    let log = w.t.log(&w.xid()).await;
    assert_eq!(log.len_of("entries"), 4);
    assert_eq!(
        log.get("rival"),
        Some(CBOR::from(vec![rival.to_cbor()])),
        "the rival as it was delivered"
    );
    // The rival is a settled entry the registrar holds.
    let view = w.t.view(&w.xid(), &other.content.entry_hash()).await;
    assert_eq!(view.text("status").as_deref(), Some("settled"));
    assert_eq!(view.uint("seq"), Some(1));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn entry_exit(pool: PgPool) {
    let w = World::founded(pool, 2).await;
    // A witness-only replacement, settled with an exit receipt.
    let mut policy = owners_policy(2);
    policy.witness = key(WITNESS2);
    let (entry, _) = w.chain.set_policy(&policy, None, A, &[A, B]);
    let settled = build::settled(&entry, &signer(EXIT), By::Exit, &w.xid(), 1, RECEIPT_TIME);
    let placed = w.t.deliver(&w.xid(), &settled).await;
    placed.ok(201);
    assert_eq!(placed.text("placed").as_deref(), Some("chain"));
    assert_eq!(placed.tip(), Some((1, entry.content.entry_hash())));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn entry_not_settled(pool: PgPool) {
    let w = World::founded(pool, 2).await;
    let (entry, _) = w.entry(1, &[A, B]);
    let by_another = build::settled(
        &entry,
        &signer(STRANGER),
        By::Witness,
        &w.xid(),
        1,
        RECEIPT_TIME,
    );
    let refused = w.t.deliver(&w.xid(), &by_another).await;
    refused.refused(422, "not-settled");
    assert_eq!(refused.reason().as_deref(), Some("receipt-invalid"));
    // An open entry delivered is rejected by the check, not `not-settled`.
    let (open, _) = w.entry(2, &[A]);
    w.t.deliver(&w.xid(), &w.settle(&open))
        .await
        .rejected(Reason::RuleNotMet.name());
    assert_eq!(w.t.log(&w.xid()).await.len_of("entries"), 1);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn entry_parent_unknown(pool: PgPool) {
    let w = World::founded(pool, 2).await;
    let ahead = w.chain.clone().then(w.entry(1, &[A, B]));
    let (entry, _) = ahead.delegate(grant(2), A, &[A, B]);
    let refused = w.t.deliver(&w.xid(), &settled(&w.xid(), &entry, 2)).await;
    refused.refused(409, "parent-unknown");
    assert_eq!(refused.tip(), Some((0, w.founding.content.entry_hash())));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn entry_unreadable_rival(pool: PgPool) {
    let mut w = World::founded(pool, 2).await;
    let entry = unreadable_entry(&w.chain, &[A, B]);
    let unreadable = w.settle(&entry);
    let placed = w.t.deliver(&w.xid(), &unreadable).await;
    placed.ok(201);
    assert_eq!(placed.text("placed").as_deref(), Some("rival"));
    assert_eq!(placed.tip(), Some((0, w.founding.content.entry_hash())));

    let log = w.t.log(&w.xid()).await;
    assert_eq!(log.len_of("entries"), 1);
    assert_eq!(
        log.get("rival"),
        Some(CBOR::from(vec![unreadable.to_cbor()]))
    );
    assert!(matches!(
        verdict(w.xid(), &log.body).verdict,
        Verdict::Reject(r) if r.reason == Reason::Unsupported && r.seq == Some(1)
    ));
    // It is not a settled readable entry: the proposal routes do not know it.
    w.t.view(&w.xid(), &entry.content.entry_hash())
        .await
        .refused(404, "unknown-proposal");
    // An unreadable entry that fails §15 check 4 is rejected with that reason.
    let other = [A, B].iter().fold(
        SignedEntry::new(
            w.chain
                .content("group.later", CBOR::from(Map::new()).to_cbor_data(), A),
        ),
        |e, seed| e.sign(&signer(*seed)),
    );
    let unsettled = build::settled(
        &other,
        &signer(STRANGER),
        By::Witness,
        &w.xid(),
        1,
        RECEIPT_TIME,
    );
    w.t.deliver(&w.xid(), &unsettled)
        .await
        .rejected("unreadable-unsettled");
    // Every later bundle carries the rival, and the registrar goes on.
    w.extend(1).await;
    assert_eq!(w.t.log(&w.xid()).await.len_of("rival"), 1);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn entry_after_unreadable(pool: PgPool) {
    let mut w = World::founded(pool, 2).await;
    let at_founding = w.chain.clone();
    w.extend(1).await;
    // The unreadable rival, whose parent is the tip at sequence 1.
    let unreadable = unreadable_entry(&w.chain, &[A, B]);
    let placed = w.t.deliver(&w.xid(), &w.settle(&unreadable)).await;
    assert_eq!(placed.text("placed").as_deref(), Some("rival"));

    // A settled entry that extends the tip is `chain`.
    w.extend(2).await;
    // A second settled entry beside an earlier entry of the chain is `rival`.
    let (beside, _) = at_founding.delegate(grant(9), A, &[A, B]);
    let placed = w.t.deliver(&w.xid(), &settled(&w.xid(), &beside, 1)).await;
    placed.ok(201);
    assert_eq!(placed.text("placed").as_deref(), Some("rival"));
    assert_eq!(placed.tip().map(|t| t.0), Some(2));

    let log = w.t.log(&w.xid()).await;
    assert_eq!(log.len_of("entries"), 3);
    assert_eq!(log.len_of("rival"), 2);
    // A verifier with no record stores both findings, and the lower governs.
    let outcome = verdict(w.xid(), &log.body);
    assert_eq!(outcome.stored.conflict.map(|c| c.seq), Some(1));
    assert_eq!(outcome.stored.unsupported, Some(2));
    assert!(matches!(outcome.verdict, Verdict::Conflict(c) if c.seq == 1));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn entry_unreadable_successor(pool: PgPool) {
    let w = World::founded(pool, 2).await;
    let unreadable = unreadable_entry(&w.chain, &[A, B]);
    w.t.deliver(&w.xid(), &w.settle(&unreadable)).await.ok(201);

    let (body, _) = w.chain.grant_body(grant(1), true);
    let content = build::delegate(
        &body,
        signer(A).public(),
        unreadable.content.entry_hash(),
        w.chain.hlc(),
    );
    let successor = SignedEntry::new(content).sign(&signer(A)).sign(&signer(B));
    let refused =
        w.t.deliver(&w.xid(), &settled(&w.xid(), &successor, 2))
            .await;
    refused.refused(409, "parent-unknown");
    assert_eq!(refused.tip().map(|t| t.0), Some(0));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn entries_out_of_order(pool: PgPool) {
    let mut w = World::founded(pool, 2).await;
    w.extend(1).await;
    let second = w.extend(2).await;
    // Entries 3, 4, and 5, built on the chain and not yet delivered.
    let mut ahead = w.chain.clone();
    let mut run = Vec::new();
    for n in 3..=5u8 {
        let (entry, state) = ahead.delegate(grant(n), A, &[A, B]);
        run.push(settled(&w.xid(), &entry, u64::from(n)));
        ahead = ahead.then((entry, state));
    }
    let refused = w.t.deliver(&w.xid(), &run[2]).await;
    refused.refused(409, "parent-unknown");
    assert_eq!(refused.tip(), Some((2, second.content.entry_hash())));
    for (settled, seq) in run.iter().zip(3u64..) {
        let placed = w.t.deliver(&w.xid(), settled).await;
        placed.ok(201);
        assert_eq!(placed.text("placed").as_deref(), Some("chain"));
        assert_eq!(placed.tip().map(|t| t.0), Some(seq));
    }
    let log = w.t.log(&w.xid()).await;
    assert_eq!(log.len_of("entries"), 6);
    assert!(matches!(
        verdict(w.xid(), &log.body).verdict,
        Verdict::Pending(_) | Verdict::Accept(_)
    ));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn chain_grows_only(pool: PgPool) {
    let mut w = World::founded(pool, 2).await;
    let entries = |log: &Answer| log.get("entries").unwrap().as_array().unwrap().to_vec();
    let mut bundles = vec![entries(&w.t.log(&w.xid()).await)];
    let at_founding = w.chain.clone();

    // A sequence of requests of every kind, accepted and refused.
    let (proposal, _) = w.entry(7, &[A]);
    w.t.submit(&w.xid(), &proposal).await.ok(201);
    bundles.push(entries(&w.t.log(&w.xid()).await));
    w.extend(1).await;
    bundles.push(entries(&w.t.log(&w.xid()).await));
    let (rival, _) = at_founding.delegate(grant(8), A, &[A, B]);
    w.t.deliver(&w.xid(), &settled(&w.xid(), &rival, 1))
        .await
        .ok(201);
    bundles.push(entries(&w.t.log(&w.xid()).await));
    let unreadable = unreadable_entry(&w.chain, &[A, B]);
    w.t.deliver(&w.xid(), &w.settle(&unreadable)).await.ok(201);
    bundles.push(entries(&w.t.log(&w.xid()).await));
    w.t.submit(&w.xid(), &proposal)
        .await
        .refused(409, "parent-not-tip");
    w.t.deliver(&w.xid(), &settled(&w.xid(), &rival, 1))
        .await
        .ok(200);
    bundles.push(entries(&w.t.log(&w.xid()).await));
    w.extend(2).await;
    w.extend(3).await;
    bundles.push(entries(&w.t.log(&w.xid()).await));

    for pair in bundles.windows(2) {
        let (earlier, later) = (&pair[0], &pair[1]);
        assert!(later.len() >= earlier.len());
        assert_eq!(&later[..earlier.len()], earlier.as_slice());
    }
    assert_eq!(bundles.last().unwrap().len(), 4);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn rival_retired(pool: PgPool) {
    let w = World::founded(pool, 2).await;
    // A rival at sequence 1, settled by the founding witness.
    let (rival, _) = w.entry(5, &[A, B]);
    let rival = w.settle(&rival);
    // The chain replaces that witness at sequence 1, then moves on under
    // the new one.
    let mut policy = owners_policy(2);
    policy.witness = key(WITNESS2);
    let (replace, state) = w.chain.set_policy(&policy, None, A, &[A, B]);
    w.t.deliver(&w.xid(), &w.settle(&replace)).await.ok(201);
    let chain = w.chain.clone().then((replace, state));
    let (next, _) = chain.delegate(grant(1), A, &[A, B]);
    let next = build::settled(
        &next,
        &signer(WITNESS2),
        By::Witness,
        &w.xid(),
        2,
        RECEIPT_TIME,
    );
    w.t.deliver(&w.xid(), &next).await.ok(201);

    // The rival is stored. This registrar never answers `retired`.
    let placed = w.t.deliver(&w.xid(), &rival).await;
    placed.ok(201);
    assert_eq!(placed.text("placed").as_deref(), Some("rival"));
    assert_eq!(w.t.log(&w.xid()).await.len_of("rival"), 1);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn refusal_changes_nothing(pool: PgPool) {
    let mut w = World::founded(pool, 2).await;
    let at_founding = w.chain.clone();
    w.extend(1).await;
    let (rival, _) = at_founding.delegate(grant(8), A, &[A, B]);
    w.t.deliver(&w.xid(), &settled(&w.xid(), &rival, 1))
        .await
        .ok(201);
    let (open, _) = w.entry(2, &[A]);
    let (approved, _) = w.entry(3, &[A, B]);
    w.t.submit(&w.xid(), &open).await.ok(201);
    w.t.submit(&w.xid(), &approved).await.ok(201);
    let (hash, digest) = (open.content.entry_hash(), open.content.sign_digest());
    let proposals = [hash, approved.content.entry_hash()];
    let before = w.t.snapshot(&w.xid(), &proposals).await;

    let xid = w.xid();
    let (stale, _) = at_founding.delegate(grant(4), A, &[A, B]);
    let (stranger, _) = w.chain.delegate(grant(4), STRANGER, &[STRANGER]);
    let (unsigned, _) = w.entry(2, &[]);
    let ahead = w.chain.clone().then(w.entry(5, &[A, B]));
    let (far, _) = ahead.delegate(grant(6), A, &[A, B]);
    let (unsettled, _) = w.entry(6, &[A, B]);
    let mut bad_sig = signer(B).sign(&digest);
    bad_sig[0] ^= 1;

    let refusals = [
        w.t.post(&format!("/groups/{}/proposals", b58(&xid)), vec![0xff])
            .await,
        w.t.post(
            &format!("/groups/{}/proposals", b58(&xid)),
            vec![0u8; wire::MAX_REQUEST + 1],
        )
        .await,
        w.t.submit(&xid, &stale).await,
        w.t.submit(&xid, &stranger).await,
        w.t.submit(&xid, &unsigned.sign(&signer(B))).await,
        w.t.submit(&xid, &unreadable_entry(&w.chain, &[A, B])).await,
        w.t.sign(&xid, &hash, &key(A), second_signature(A, &digest))
            .await,
        w.t.sign(&xid, &hash, &key(B), bad_sig).await,
        w.t.sign(&xid, &hash, &key(STRANGER), signer(STRANGER).sign(&digest))
            .await,
        w.t.sign(&xid, &[3u8; 32], &key(B), signer(B).sign(&digest))
            .await,
        w.t.deliver(&xid, &settled(&xid, &far, 3)).await,
        w.t.deliver(
            &xid,
            &build::settled(
                &unsettled,
                &signer(STRANGER),
                By::Witness,
                &xid,
                2,
                RECEIPT_TIME,
            ),
        )
        .await,
    ];
    let expected = [400, 429, 409, 422, 422, 422, 409, 422, 422, 404, 409, 422];
    for (refusal, status) in refusals.iter().zip(expected) {
        assert_eq!(
            refusal.status.as_u16(),
            status,
            "{}",
            refusal.cbor().diagnostic()
        );
        assert!(refusal.error().is_some());
    }
    assert_eq!(w.t.snapshot(&xid, &proposals).await, before);
}
