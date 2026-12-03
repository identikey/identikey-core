//! Deliveries (profile 6.7) and reading a settled entry (profile 6.8).

use identikey_group::{
    scenarios::{A, B, Chain, EXIT, EXIT2, WITNESS2, WITNESS3, grant, key},
    settle::By,
};
use sqlx::PgPool;

use crate::{
    Group, K, RECEIPT_TIME, Refused, W, common::salt, found, founding_with, is_receipt_of,
    own_unexplained, policy_entry, replacement, settled_by, settled_in, unreadable_entry,
};

fn placed(answer: &crate::Answer) -> String {
    answer.text("placed").expect("a Placed map")
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn entries_statuses(pool: PgPool) {
    let g = Group::founded(pool).await;
    let xid = g.xid();
    let (e2, _) = replacement(&g.chain, WITNESS2);
    let (r1, _) = replacement(&g.chain, WITNESS3);
    let e2s = settled_by(EXIT, By::Exit, &xid, &e2, 1, RECEIPT_TIME);
    let r1s = settled_by(EXIT, By::Exit, &xid, &r1, 1, RECEIPT_TIME);
    let tip = Some((1, e2.content.entry_hash()));

    let answers = [
        g.w.deliver(&xid, &e2s).await,
        g.w.deliver(&xid, &e2s).await,
        g.w.deliver(&xid, &r1s).await,
        g.w.deliver(&xid, &r1s).await,
    ];
    let got: Vec<(u16, String)> = answers
        .iter()
        .map(|a| (a.status.as_u16(), placed(a)))
        .collect();
    assert_eq!(
        got,
        [
            (201, "chain".to_owned()),
            (200, "known".to_owned()),
            (201, "rival".to_owned()),
            (200, "rival".to_owned()),
        ]
    );
    for answer in &answers {
        assert_eq!(answer.tip(), tip);
    }
    assert_eq!(g.w.row_count(&xid).await, 2);
    assert_eq!(g.w.record(&xid).await.conflict.map(|c| c.seq), Some(1));
    assert!(!g.w.recovering().await);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn entries_other_key_receipt(pool: PgPool) {
    let g = Group::founded(pool).await;
    let xid = g.xid();
    let (entry, _) = replacement(&g.chain, WITNESS2);
    let settled = settled_by(EXIT, By::Exit, &xid, &entry, 1, RECEIPT_TIME);
    let delivered = g.w.deliver(&xid, &settled).await;
    delivered.ok(201);
    assert_eq!(placed(&delivered), "chain");
    let row = g.w.row(&xid, 1).await;
    assert_eq!(row.signer, key(EXIT));
    assert_eq!(row.label, "exit");
    assert!(!row.own);
    assert_eq!(row.receipt.as_deref(), Some(settled.receipt.as_slice()));
    assert_eq!(row.time, RECEIPT_TIME);
    assert!(!g.w.recovering().await);
    assert_eq!(g.w.record(&xid).await.tip.map(|t| t.seq), Some(1));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn entries_own_receipt_unknown(pool: PgPool) {
    let mut g = Group::founded(pool).await;
    let xid = g.xid();
    let (g2, _) = found(&g.w, salt(2)).await;
    let before = g.chain.clone();

    let e = g.entry(1);
    let settled = own_unexplained(&xid, &e.0, 1);
    g.import(e.clone(), &settled).await;
    let row = g.w.row(&xid, 1).await;
    assert!(row.own && row.signer == g.w.key() && row.label == "witness");
    assert_eq!(row.time, RECEIPT_TIME);
    assert!(row.receipt.is_none());
    assert!(g.w.recovering().await);

    // Every request after it that would sign something new.
    let (other, _) = before.delegate(grant(2), A, &[A, B]);
    g.w.settle(&xid, &other).await.is("witness-recovering");
    let (in_g2, _) = g2.delegate(grant(1), A, &[A, B]);
    g.w.settle(&g2.xid, &in_g2).await.is("witness-recovering");
    g.w.head(&g2.xid, None).await.is("witness-recovering");
    g.w.head(&xid, None).await.is("witness-recovering");
    assert_eq!(g.w.row_count(&g2.xid).await, 1);

    g.w.end_recovery().await;
    let refused = g.w.settle(&xid, &other).await;
    refused.is("sequence-settled");
    assert_eq!(refused.uint("seq"), Some(1));
    // The row answers with the receipt K signed, byte for byte.
    let read = g.w.read(&xid, 1).await;
    read.ok(200);
    assert_eq!(read.body, settled.to_cbor().to_cbor_data());
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn entries_lower_finding(pool: PgPool) {
    let mut g = Group::founded(pool).await;
    let xid = g.xid();
    let mut at = vec![g.chain.clone()];
    for n in 1..=4 {
        g.extend(n).await;
        at.push(g.chain.clone());
    }
    // A conflict at 4.
    let (rival4, _) = replacement(&at[3], WITNESS2);
    let first =
        g.w.deliver(
            &xid,
            &settled_by(EXIT, By::Exit, &xid, &rival4, 4, RECEIPT_TIME),
        )
        .await;
    first.ok(201);
    assert_eq!(placed(&first), "rival");
    assert_eq!(g.w.record(&xid).await.conflict.map(|c| c.seq), Some(4));

    // A rival beside the entry at 2 moves the finding down.
    let (rival2, _) = replacement(&at[1], WITNESS2);
    let second =
        g.w.deliver(
            &xid,
            &settled_by(EXIT, By::Exit, &xid, &rival2, 2, RECEIPT_TIME),
        )
        .await;
    second.ok(201);
    assert_eq!(placed(&second), "rival");
    assert_eq!(second.tip(), Some(g.tip()));
    let record = g.w.record(&xid).await;
    assert_eq!(record.conflict.map(|c| c.seq), Some(2));
    assert_eq!(record.tip.map(|t| t.seq), Some(4));
    // And the one at 4, delivered again, does not move it back.
    let again =
        g.w.deliver(
            &xid,
            &settled_by(EXIT, By::Exit, &xid, &rival4, 4, RECEIPT_TIME),
        )
        .await;
    again.ok(200);
    assert_eq!(placed(&again), "rival");
    assert_eq!(g.w.record(&xid).await.conflict.map(|c| c.seq), Some(2));
    let refused = g.w.head(&xid, None).await;
    refused.is("group-conflict");
    assert_eq!(refused.uint("seq"), Some(2));
    assert_eq!(g.w.row_count(&xid).await, 5);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn entries_unreadable(pool: PgPool) {
    let mut g = Group::founded(pool).await;
    g.extend(1).await;
    let xid = g.xid();
    let entry = unreadable_entry(&g.chain, &[A, B]);
    let delivered = g.w.deliver(&xid, &own_unexplained(&xid, &entry, 2)).await;
    delivered.ok(201);
    assert_eq!(placed(&delivered), "rival");
    assert_eq!(delivered.tip(), Some(g.tip()));
    assert_eq!(g.w.row_count(&xid).await, 2);
    let record = g.w.record(&xid).await;
    assert_eq!(record.unsupported, Some(2));
    assert_eq!(record.tip.map(|t| t.seq), Some(1));
    assert!(g.w.recovering().await);

    let (next, _) = g.entry(2);
    g.w.settle(&xid, &next).await.is("witness-recovering");
    g.w.head(&xid, None).await.is("witness-recovering");
    g.w.end_recovery().await;
    let refused = g.w.settle(&xid, &next).await;
    refused.is("group-unsupported");
    assert_eq!(refused.uint("seq"), Some(2));
    let head = g.w.head(&xid, None).await;
    head.is("group-unsupported");
    assert_eq!(head.uint("seq"), Some(2));
    assert_eq!(g.w.row_count(&xid).await, 2);
    assert_eq!(g.w.witness.heads_signed(), 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn entries_rival_retired(pool: PgPool) {
    let mut g = Group::founded(pool).await;
    let xid = g.xid();
    let at0 = g.chain.clone();
    g.extend(1).await;
    // Sequence 2 replaces the exit key.
    let mut policy = g.chain.state.policy.clone();
    policy.exit = Some(key(EXIT2));
    let next = policy_entry(&g.chain, &policy);
    g.settle(next).await;

    let (rival, _) = replacement(&at0, WITNESS2);
    let delivered =
        g.w.deliver(
            &xid,
            &settled_by(EXIT, By::Exit, &xid, &rival, 1, RECEIPT_TIME),
        )
        .await;
    delivered.ok(200);
    assert_eq!(placed(&delivered), "ignored");
    assert_eq!(delivered.tip(), Some(g.tip()));
    let record = g.w.record(&xid).await;
    assert!(record.conflict.is_none() && record.unsupported.is_none());

    let (entry, answer) = g.extend(2).await;
    assert!(is_receipt_of(&settled_in(&answer), &g.w.key(), &xid, 3));
    assert_eq!(
        g.w.row(&xid, 3).await.entry_hash,
        entry.content.entry_hash()
    );
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn finding_with_own_receipt(pool: PgPool) {
    let mut g = Group::founded(pool).await;
    let xid = g.xid();
    let at0 = g.chain.clone();
    g.extend(1).await;
    let (other, _) = at0.delegate(grant(2), A, &[A, B]);
    let delivered = g.w.deliver(&xid, &own_unexplained(&xid, &other, 1)).await;
    delivered.ok(201);
    assert_eq!(placed(&delivered), "rival");
    assert_eq!(g.w.record(&xid).await.conflict.map(|c| c.seq), Some(1));
    assert!(g.w.recovering().await);
    assert_eq!(g.w.row_count(&xid).await, 2);

    let (next, _) = g.entry(3);
    g.w.settle(&xid, &next).await.is("witness-recovering");
    g.w.head(&xid, None).await.is("witness-recovering");
    g.w.end_recovery().await;
    let refused = g.w.settle(&xid, &next).await;
    refused.is("group-conflict");
    assert_eq!(refused.uint("seq"), Some(1));
    let head = g.w.head(&xid, None).await;
    head.is("group-conflict");
    assert_eq!(head.uint("seq"), Some(1));
    assert_eq!(g.w.witness.heads_signed(), 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn witness_not_serving(pool: PgPool) {
    let w = W::new(pool).await;
    let (signed, state) = founding_with(WITNESS2, salt(4));
    let h0 = Chain::start(&signed, state);
    let h = h0.xid;
    let (after, _) = h0.delegate(grant(1), A, &[A, B]);
    w.settle(&h, &after).await.is("unknown-group");
    w.head(&h, None).await.is("unknown-group");
    w.deliver(
        &h,
        &settled_by(WITNESS2, By::Witness, &h, &signed, 0, RECEIPT_TIME),
    )
    .await
    .is("unknown-group");
    w.deliver(
        &h,
        &settled_by(WITNESS2, By::Witness, &h, &after, 1, RECEIPT_TIME),
    )
    .await
    .is("unknown-group");
    w.read(&h, 0).await.is("unknown-group");
    assert!(!w.serves(&h).await);
    assert_eq!(w.totals().await, (0, 0));
    assert!(!w.recovering().await);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn delivered_founding_entry_of_another_group(pool: PgPool) {
    let g = Group::founded(pool).await;
    let (other, _) = founding_with(WITNESS2, salt(5));
    let h = other.content.xid();
    let refused =
        g.w.deliver(
            &g.xid(),
            &settled_by(WITNESS2, By::Witness, &h, &other, 0, RECEIPT_TIME),
        )
        .await;
    refused.rejected("xid-mismatch");
    assert_eq!(g.w.row_count(&g.xid()).await, 1);
    // The group's own founding entry is an entry of the chain.
    let own = g.w.read(&g.xid(), 0).await;
    let known = g.w.deliver_raw(&g.xid(), own.body.clone()).await;
    known.ok(200);
    assert_eq!(placed(&known), "known");
    assert!(!g.w.recovering().await);
    let _ = (K, B);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn entry_by_sequence(pool: PgPool) {
    let mut g = Group::founded(pool).await;
    let xid = g.xid();
    let (_, settled_here) = g.extend(1).await;
    let next = replacement(&g.chain, WITNESS2);
    let delivered = settled_by(EXIT, By::Exit, &xid, &next.0, 2, RECEIPT_TIME);
    g.import(next, &delivered).await;

    let one = g.w.read(&xid, 1).await;
    one.ok(200);
    assert_eq!(one.body, settled_here.body);
    let two = g.w.read(&xid, 2).await;
    two.ok(200);
    assert_eq!(two.body, delivered.to_cbor().to_cbor_data());
    let three = g.w.read(&xid, 3).await;
    three.is("unknown-sequence");
    assert_eq!(three.tip(), Some(g.tip()));
    assert_eq!(three.tip().map(|t| t.0), Some(2));
    // Reading is the same during recovery.
    g.w.witness.start_recovery(None).await.unwrap();
    assert_eq!(g.w.read(&xid, 1).await.body, one.body);
    assert_eq!(g.w.read(&xid, 2).await.body, two.body);
}
