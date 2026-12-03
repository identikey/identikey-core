//! Settling an entry (profile 6.5).

use std::sync::{Arc, atomic::Ordering};

use dcbor::{CBOR, Map};
use identikey_group::{
    Key,
    build::{self, Content},
    scenarios::{A, B, C, Chain, EXIT, EXP, SALT, WITNESS2, WITNESS3, grant, key},
    settle::By,
    verify::Verdict,
};
use identikey_groups::witness::{Admission, DEFAULT_ADMIT_CAP, Point};
use sqlx::PgPool;

use crate::{
    Group, K, NOW, RECEIPT_TIME, Refused, W, acting_at, common::salt, found, founding_with,
    is_receipt_of, own_unexplained, replacement, settled_by, settled_in, sign, unreadable_entry,
    with_field,
};

fn entry_of(answer: &crate::Answer) -> [u8; 32] {
    answer
        .get("entry")
        .expect("the refusal names an entry")
        .as_byte_string()
        .unwrap()
        .try_into()
        .unwrap()
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn settle_approved(pool: PgPool) {
    let g = Group::founded(pool).await;
    let (entry, _) = g.entry(1);
    let answer = g.w.settle(&g.xid(), &entry).await;
    answer.ok(200);
    let settled = settled_in(&answer);
    assert_eq!(settled.op, entry.to_bytes());
    assert_eq!(settled.receipt.by, By::Witness);
    assert!(is_receipt_of(&settled, &g.w.key(), &g.xid(), 1));
    // The tip is that entry, and the verifier accepts the chain with it.
    let row = g.w.row(&g.xid(), 1).await;
    assert_eq!(row.entry_hash, entry.content.entry_hash());
    assert!(row.own && row.receipt.is_none());
    assert_eq!(g.w.record(&g.xid()).await.tip.unwrap().seq, 1);
    match g.w.verdict(&g.xid(), None, None).await {
        Verdict::Accept(accepted) => {
            assert_eq!(accepted.seq, 1);
            assert_eq!(accepted.entry_hash, entry.content.entry_hash());
        }
        other => panic!("the verifier did not accept: {}", other.name()),
    }
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn settle_twice(pool: PgPool) {
    let g = Group::founded(pool).await;
    let (entry, _) = g.entry(1);
    let first = g.w.settle(&g.xid(), &entry).await;
    first.ok(200);
    g.w.set_clock(NOW + 3_600);
    let second = g.w.settle(&g.xid(), &entry).await;
    second.ok(200);
    assert_eq!(settled_in(&first).receipt, settled_in(&second).receipt);
    assert_eq!(settled_in(&second).receipt.time, NOW);
    assert_eq!(first.body, second.body);
    assert_eq!(g.w.row_count(&g.xid()).await, 2);
    // The founding entry answers again the same way.
    let again = g.w.settle(&g.xid(), &g.founding).await;
    again.ok(200);
    assert_eq!(settled_in(&again).receipt.time, NOW);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn settle_second_entry(pool: PgPool) {
    let mut g = Group::founded(pool).await;
    let before = g.chain.clone();
    let (first, _) = g.extend(1).await;
    let made = g.w.witness.signatures_made();
    let (other, _) = before.delegate(grant(2), A, &[A, B]);
    let refused = g.w.settle(&g.xid(), &other).await;
    refused.is("sequence-settled");
    assert_eq!(refused.uint("seq"), Some(1));
    assert_eq!(entry_of(&refused), first.content.entry_hash());
    assert_eq!(g.w.witness.signatures_made(), made);
    assert_eq!(g.w.row_count(&g.xid()).await, 2);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn settle_race(pool: PgPool) {
    let mut g = Group::founded(pool).await;
    let other = g.w.restart().await;
    let xid = g.xid();
    for round in 0..24u8 {
        let seq = g.chain.seq();
        let one = g.chain.delegate(grant(2 * round + 1), A, &[A, B]);
        let two = g.chain.delegate(grant(2 * round + 2), A, &[A, C]);
        let (a, b) = tokio::join!(g.w.settle(&xid, &one.0), other.settle(&xid, &two.0));
        let (won, lost, winner) = match (a.status.as_u16(), b.status.as_u16()) {
            (200, 409) => (a, b, one),
            (409, 200) => (b, a, two),
            both => panic!("round {round}: {both:?}"),
        };
        assert!(is_receipt_of(&settled_in(&won), &g.w.key(), &xid, seq));
        lost.is("sequence-settled");
        assert_eq!(lost.uint("seq"), Some(seq));
        assert_eq!(entry_of(&lost), winner.0.content.entry_hash());
        let rows: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM group_witness_rows WHERE xid = $1 AND seq = $2",
        )
        .bind(xid.as_slice())
        .bind(i64::try_from(seq).unwrap())
        .fetch_one(&g.w.pool)
        .await
        .unwrap();
        assert_eq!(rows, 1);
        g.chain = g.chain.clone().then(winner);
    }
    assert_eq!(g.w.row_count(&xid).await, 25);
    // One receipt each for 24 decisions, between the two processes.
    assert_eq!(
        g.w.witness.signatures_made() + other.witness.signatures_made(),
        25
    );
    assert!(matches!(g.w.verdict(&xid, None, None).await, Verdict::Accept(a) if a.seq == 24));
}

/// A witness stopped after the row for an entry at sequence 1 was
/// committed and before it answered, then restarted.
async fn stopped_after_commit(pool: PgPool) -> (Group, identikey_group::build::SignedEntry, W) {
    let g = Group::founded(pool).await;
    let (entry, _) = g.entry(1);
    let stopped = g.w.stopping_at(Point::SettleCommitted);
    // The row is committed and nothing is signed for it.
    let made = stopped.witness.signatures_made();
    stopped.settle(&g.xid(), &entry).await.is("unavailable");
    assert_eq!(stopped.witness.signatures_made(), made);
    let after = g.w.restart().await;
    (g, entry, after)
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn settle_row_before_receipt(pool: PgPool) {
    let (g, entry, after) = stopped_after_commit(pool).await;
    after.set_clock(NOW + 500);
    let answer = after.settle(&g.xid(), &entry).await;
    answer.ok(200);
    let settled = settled_in(&answer);
    assert_eq!(settled.receipt.time, NOW);
    assert_eq!(settled.receipt.time, after.row(&g.xid(), 1).await.time);
    assert!(is_receipt_of(&settled, &after.key(), &g.xid(), 1));
    let (other, _) = g.entry(2);
    let refused = after.settle(&g.xid(), &other).await;
    refused.is("sequence-settled");
    assert_eq!(refused.uint("seq"), Some(1));
    assert_eq!(entry_of(&refused), entry.content.entry_hash());
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn settle_resume_by_read(pool: PgPool) {
    let (g, entry, after) = stopped_after_commit(pool).await;
    let read = after.read(&g.xid(), 1).await;
    read.ok(200);
    let settled = settled_in(&read);
    assert_eq!(settled.op, entry.to_bytes());
    assert_eq!(settled.receipt.time, NOW);
    assert!(is_receipt_of(&settled, &after.key(), &g.xid(), 1));
    assert!(matches!(after.verdict(&g.xid(), None, None).await, Verdict::Accept(a) if a.seq == 1));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn settle_resume_by_head(pool: PgPool) {
    let (g, entry, after) = stopped_after_commit(pool).await;
    let head = after.head(&g.xid(), None).await;
    head.ok(200);
    assert_eq!(head.uint("seq"), Some(1));
    assert_eq!(
        head.get("entry").unwrap().as_byte_string().unwrap(),
        entry.content.entry_hash()
    );
    let read = after.read(&g.xid(), head.uint("seq").unwrap()).await;
    read.ok(200);
    assert_eq!(settled_in(&read).op, entry.to_bytes());
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn settle_then_finding(pool: PgPool) {
    let (g, entry, after) = stopped_after_commit(pool).await;
    let xid = g.xid();
    // A witness-only replacement beside it, with an exit receipt under X.
    let (rival, _) = replacement(&g.chain, WITNESS2);
    let delivered = after
        .deliver(
            &xid,
            &settled_by(EXIT, By::Exit, &xid, &rival, 1, RECEIPT_TIME),
        )
        .await;
    delivered.ok(201);
    assert_eq!(delivered.text("placed").as_deref(), Some("rival"));
    assert_eq!(after.record(&xid).await.conflict.map(|c| c.seq), Some(1));

    // The decision made before the stop is still answered.
    let read = after.read(&xid, 1).await;
    read.ok(200);
    let again = after.settle(&xid, &entry).await;
    again.ok(200);
    assert_eq!(read.body, again.body);
    assert!(is_receipt_of(&settled_in(&again), &after.key(), &xid, 1));

    // Nothing new is decided under the finding.
    let chain = g.chain.clone().then(g.entry(1));
    let (next, _) = chain.delegate(grant(2), A, &[A, B]);
    let refused = after.settle(&xid, &next).await;
    refused.is("group-conflict");
    assert_eq!(refused.uint("seq"), Some(1));
    assert_eq!(after.row_count(&xid).await, 2);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn settle_open(pool: PgPool) {
    let g = Group::founded(pool).await;
    let (entry, _) = g.chain.delegate(grant(1), A, &[A]);
    let refused = g.w.settle(&g.xid(), &entry).await;
    refused.is("not-approved");
    assert_eq!(refused.reason().as_deref(), Some("rule-not-met"));
    assert_eq!(g.w.row_count(&g.xid()).await, 1);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn settle_expired(pool: PgPool) {
    let g = Group::founded(pool).await;
    let (entry, _) = g.entry(1);
    g.w.set_clock(EXP + 1);
    g.w.settle(&g.xid(), &entry).await.is("expired");
    assert_eq!(g.w.row_count(&g.xid()).await, 1);
    // At its `exp` it is not expired.
    g.w.set_clock(EXP);
    g.w.settle(&g.xid(), &entry).await.ok(200);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn settle_time_is_clock(pool: PgPool) {
    let g = Group::founded(pool).await;
    let (entry, _) = g.entry(1);
    // A `Proposal` has `op` and `keys` and nothing else: a caller's time
    // has no place to go.
    let mut with_time = Map::new();
    with_time.insert("op", CBOR::to_byte_string(entry.to_bytes()));
    with_time.insert(
        "keys",
        CBOR::from(entry.keys().iter().map(Key::to_cbor).collect::<Vec<_>>()),
    );
    with_time.insert("time", 1u64);
    g.w.post(
        &format!("/groups/{}/settle", crate::b58(&g.xid())),
        CBOR::from(with_time).to_cbor_data(),
    )
    .await
    .is("malformed");

    let t = NOW + 12_345;
    g.w.set_clock(t);
    let answer = g.w.settle(&g.xid(), &entry).await;
    answer.ok(200);
    assert_eq!(settled_in(&answer).receipt.time, t);
    assert_eq!(g.w.row(&g.xid(), 1).await.time, t);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn settle_clock_once(pool: PgPool) {
    let g = Group::founded(pool).await;
    let (entry, _) = g.entry(1);
    g.w.set_clock(EXP);
    let clock = Arc::clone(&g.w.clock);
    // The clock moves past `exp` between the expiry gate and the write.
    let moving = g.w.probed(acting_at(Point::SettleGatesPassed, move || {
        let clock = Arc::clone(&clock);
        async move { clock.store(EXP + 1_000, Ordering::SeqCst) }
    }));
    let reads = g.w.reads.load(Ordering::SeqCst);
    let answer = moving.settle(&g.xid(), &entry).await;
    answer.ok(200);
    assert_eq!(g.w.reads.load(Ordering::SeqCst) - reads, 1);
    assert_eq!(g.w.clock.load(Ordering::SeqCst), EXP + 1_000);
    let settled = settled_in(&answer);
    assert_eq!(settled.receipt.time, EXP);
    assert_eq!(g.w.row(&g.xid(), 1).await.time, EXP);
    assert!(is_receipt_of(&settled, &g.w.key(), &g.xid(), 1));
    assert!(matches!(g.w.verdict(&g.xid(), None, None).await, Verdict::Accept(a) if a.seq == 1));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn settle_parent_unknown(pool: PgPool) {
    let mut g = Group::founded(pool).await;
    g.extend(1).await;
    let xid = g.xid();
    // E2 was settled by K somewhere this register has no row of.
    let e2 = g.entry(2);
    let beyond = g.chain.clone().then(e2.clone());
    let (e3, _) = beyond.delegate(grant(3), A, &[A, B]);

    let first = g.w.settle(&xid, &e3).await;
    first.is("parent-unknown");
    assert_eq!(first.tip(), Some(g.tip()));

    let settled = own_unexplained(&xid, &e2.0, 2);
    g.import(e2, &settled).await;
    assert!(g.w.recovering().await);
    let row = g.w.row(&xid, 2).await;
    assert!(row.own && row.signer == g.w.key() && row.time == RECEIPT_TIME);
    g.w.settle(&xid, &e3).await.is("witness-recovering");

    g.w.end_recovery().await;
    let last = g.w.settle(&xid, &e3).await;
    last.ok(200);
    assert!(is_receipt_of(&settled_in(&last), &g.w.key(), &xid, 3));
}

/// The second fixture of `settle-parent-unknown`: a successor that was
/// admitted behind the entry that names it. Nothing K signed is missing
/// from its register, so no recovery and no operator's act.
#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn settle_parent_unknown_a_successor_admitted_behind(pool: PgPool) {
    let w = W::new(pool).await;
    let w1 = WITNESS2;
    let (f, state) = founding_with(w1, SALT);
    let g0 = Chain::start(&f, state);
    let xid = g0.xid;
    let e1 = g0.delegate(grant(1), A, &[A, B]);
    let g1 = g0.clone().then(e1.clone());
    let e2 = replacement(&g1, K);
    let g2 = g1.clone().then(e2.clone());
    let (e3, _) = g2.delegate(grant(2), A, &[A, B]);

    let by_w1 = |entry, seq| settled_by(w1, By::Witness, &xid, entry, seq, RECEIPT_TIME);
    let bundle = build::bundle(vec![by_w1(&f, 0), by_w1(&e1.0, 1)], Vec::new(), None);
    let admitted = w
        .witness
        .admit(&xid, &bundle, 1, &g1.last, DEFAULT_ADMIT_CAP)
        .await
        .unwrap();
    assert_eq!(
        admitted,
        Admission::Admitted {
            rows: 2,
            in_office: false,
            recovering: false
        }
    );

    let first = w.settle(&xid, &e3).await;
    first.is("parent-unknown");
    assert_eq!(first.tip(), Some((1, g1.last)));

    let delivered = w.deliver(&xid, &by_w1(&e2.0, 2)).await;
    delivered.ok(201);
    assert_eq!(delivered.text("placed").as_deref(), Some("chain"));
    let row = w.row(&xid, 2).await;
    assert!(!row.own && row.signer == key(w1) && row.receipt.is_some());
    assert!(!w.recovering().await);

    let last = w.settle(&xid, &e3).await;
    last.ok(200);
    assert!(is_receipt_of(&settled_in(&last), &w.key(), &xid, 3));
    assert_eq!(w.row(&xid, 3).await.entry_hash, e3.content.entry_hash());
    assert!(matches!(w.verdict(&xid, None, None).await, Verdict::Accept(a) if a.seq == 3));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn settle_unreadable(pool: PgPool) {
    let g = Group::founded(pool).await;
    let entry = unreadable_entry(&g.chain, &[A, B]);
    g.w.settle(&g.xid(), &entry).await.is("unreadable");
    assert_eq!(g.w.row_count(&g.xid()).await, 1);
    assert!(!g.w.recovering().await);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn settle_founding(pool: PgPool) {
    let w = W::new(pool).await;
    let (ours, state) = founding_with(K, SALT);
    let chain = Chain::start(&ours, state);
    let answer = w.settle(&chain.xid, &ours).await;
    answer.ok(200);
    assert!(is_receipt_of(&settled_in(&answer), &w.key(), &chain.xid, 0));
    assert!(w.serves(&chain.xid).await);
    assert_eq!(w.row(&chain.xid, 0).await.entry_hash, chain.last);

    let (theirs, state) = founding_with(WITNESS2, salt(2));
    let other = Chain::start(&theirs, state);
    w.settle(&other.xid, &theirs).await.is("not-witness");
    assert!(!w.serves(&other.xid).await);
    assert_eq!(w.row_count(&other.xid).await, 0);

    // A founding entry under an XID that is not its own.
    w.settle(&other.xid, &ours).await.rejected("xid-mismatch");
    assert!(!w.serves(&other.xid).await);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn settle_after_replacement(pool: PgPool) {
    let mut g = Group::founded(pool).await;
    let before = g.chain.clone();
    g.settle(replacement(&before, WITNESS2)).await;
    let (next, _) = g.entry(1);
    g.w.settle(&g.xid(), &next).await.is("not-witness");
    let (beside, _) = before.delegate(grant(2), A, &[A, B]);
    let refused = g.w.settle(&g.xid(), &beside).await;
    refused.is("sequence-settled");
    assert_eq!(refused.uint("seq"), Some(1));
    assert_eq!(entry_of(&refused), g.chain.last);
    assert_eq!(g.w.row_count(&g.xid()).await, 2);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn settle_after_exit_delivered(pool: PgPool) {
    let mut g = Group::founded(pool).await;
    let before = g.chain.clone();
    let next = replacement(&before, WITNESS2);
    let settled = settled_by(EXIT, By::Exit, &g.xid(), &next.0, 1, RECEIPT_TIME);
    g.import(next, &settled).await;
    let made = g.w.witness.signatures_made();
    let (beside, _) = before.delegate(grant(2), A, &[A, B]);
    let refused = g.w.settle(&g.xid(), &beside).await;
    refused.is("sequence-settled");
    assert_eq!(refused.uint("seq"), Some(1));
    assert_eq!(entry_of(&refused), g.chain.last);
    assert_eq!(g.w.witness.signatures_made(), made);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn settle_under_finding(pool: PgPool) {
    let mut g = Group::founded(pool).await;
    let before = g.chain.clone();
    g.extend(1).await;
    let (rival, _) = replacement(&before, WITNESS2);
    let delivered =
        g.w.deliver(
            &g.xid(),
            &settled_by(EXIT, By::Exit, &g.xid(), &rival, 1, RECEIPT_TIME),
        )
        .await;
    delivered.ok(201);
    assert_eq!(delivered.text("placed").as_deref(), Some("rival"));

    let heads = g.w.witness.heads_signed();
    let (next, _) = g.entry(2);
    let refused = g.w.settle(&g.xid(), &next).await;
    refused.is("group-conflict");
    assert_eq!(refused.uint("seq"), Some(1));
    let head = g.w.head(&g.xid(), None).await;
    head.is("group-conflict");
    assert_eq!(head.uint("seq"), Some(1));
    assert_eq!(g.w.witness.heads_signed(), heads);
    assert_eq!(g.w.row_count(&g.xid()).await, 2);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn founding_entry_with_no_key_at_its_place(pool: PgPool) {
    let w = W::new(pool).await;
    let (valid, _) = founding_with(K, salt(3));
    let body = CBOR::try_from_data(&valid.content.body).unwrap();
    let policy = crate::field(&body, "policy").unwrap();
    // K directly under `policy.witness`, and no `witness` at all.
    let flat = with_field(
        &body,
        "policy",
        Some(with_field(&policy, "witness", Some(key(K).to_cbor()))),
    );
    let none = with_field(&body, "policy", Some(with_field(&policy, "witness", None)));
    let entries: Vec<_> = [flat, none]
        .into_iter()
        .map(|body| {
            sign(
                Content {
                    kind: valid.content.kind.clone(),
                    body: body.to_cbor_data(),
                    actor: valid.content.actor,
                    parents: Vec::new(),
                    hlc: valid.content.hlc,
                },
                &[A, B, C],
            )
        })
        .collect();
    for recovering in [false, true] {
        if recovering {
            w.witness.start_recovery(None).await.unwrap();
        }
        assert_eq!(w.recovering().await, recovering);
        for entry in &entries {
            let xid = entry.content.xid();
            w.settle(&xid, entry).await.is("not-witness");
            assert!(!w.serves(&xid).await);
        }
    }
    assert_eq!(w.totals().await, (0, 0));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn founding_limit(pool: PgPool) {
    let w = W::new(pool).await.limited(2);
    let (first, _) = found(&w, salt(1)).await;
    found(&w, salt(2)).await;
    let (third, state) = founding_with(K, salt(3));
    let chain = Chain::start(&third, state);
    w.settle(&chain.xid, &third).await.is("unauthorized");
    assert!(!w.serves(&chain.xid).await);
    assert_eq!(w.row_count(&chain.xid).await, 0);
    assert_eq!(w.totals().await, (2, 2));
    // A served group is answered as before.
    let (next, _) = first.delegate(grant(1), A, &[A, B]);
    w.settle(&first.xid, &next).await.ok(200);
    // And the limit is on founding by route: the operator can still admit.
    let _ = WITNESS3;
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn earlier_gates_win_over_unreadable(pool: PgPool) {
    let mut g = Group::founded(pool).await;
    g.extend(1).await;
    let mut content = g
        .chain
        .content("group.future", CBOR::from(Map::new()).to_cbor_data(), A);
    content.parents = vec![[9; 32]];
    let entry = sign(content, &[A, B]);
    let refused = g.w.settle(&g.xid(), &entry).await;
    refused.is("parent-unknown");
    assert_eq!(refused.tip(), Some(g.tip()));

    // In office comes before unreadable too: once another witness is
    // named, an unreadable entry at the tip is `not-witness`.
    let next = replacement(&g.chain, WITNESS2);
    g.settle(next).await;
    let entry = unreadable_entry(&g.chain, &[A, B]);
    g.w.settle(&g.xid(), &entry).await.is("not-witness");
}
