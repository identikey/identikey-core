//! Receipt inspection (profile 6.4 rule 11).

use dcbor::{CBOR, Map};
use identikey_group::{
    Settled,
    build::{self, Content},
    scenarios::{A, B, Chain, EXIT, STRANGER, WITNESS2, grant, key, signer},
    settle::By,
};
use sqlx::PgPool;

use crate::{
    Group, K, RECEIPT_TIME, Refused, W, common::salt, found, founding_with, own_unexplained,
    replacement, settled_by, settled_in, sign, with_field,
};

fn placed(answer: &crate::Answer) -> String {
    answer.text("placed").expect("a Placed map")
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn own_receipt_unserved_group(pool: PgPool) {
    let w = W::new(pool).await;
    let (signed, state) = founding_with(K, salt(6));
    let h = Chain::start(&signed, state).xid;
    w.deliver(&h, &own_unexplained(&h, &signed, 0))
        .await
        .is("unknown-group");
    assert!(!w.serves(&h).await);
    assert_eq!(w.totals().await, (0, 0));
    assert!(w.recovering().await);
    let events = w.witness.status().await.unwrap().events;
    let evidence = events
        .iter()
        .find(|e| e.cause == "unexplained-receipt")
        .expect("the evidence is recorded");
    assert_eq!(evidence.xid.as_deref(), Some(h.as_slice()));
    assert_eq!(evidence.seq, Some(0));
    // The same receipt shown again is the same evidence.
    w.deliver(&h, &own_unexplained(&h, &signed, 0))
        .await
        .is("unknown-group");
    let events = w.witness.status().await.unwrap().events;
    let shown: Vec<_> = events
        .iter()
        .filter(|e| e.cause == "unexplained-receipt")
        .collect();
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].seen, 2);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn own_receipt_wrong_label(pool: PgPool) {
    let g = Group::founded(pool).await;
    let xid = g.xid();
    let (entry, _) = g.entry(1);
    // K signed the witness transcript of §9; the `Settled` says `exit`.
    let honest = own_unexplained(&xid, &entry, 1);
    let mislabelled = Settled {
        by: By::Exit,
        ..honest
    };
    let refused = g.w.deliver(&xid, &mislabelled).await;
    refused.is("not-settled");
    assert_eq!(refused.reason().as_deref(), Some("exit-not-admissible"));
    assert_eq!(g.w.row_count(&xid).await, 1);
    assert!(g.w.recovering().await);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn own_receipt_wrong_label_the_exit_transcript(pool: PgPool) {
    // The other way round: K signed the exit transcript. No row can explain
    // a receipt under that label, whatever `by` says.
    let g = Group::founded(pool).await;
    let xid = g.xid();
    let (entry, _) = g.entry(1);
    let exit_signed = settled_by(K, By::Exit, &xid, &entry, 1, RECEIPT_TIME);
    let as_witness = Settled {
        by: By::Witness,
        ..exit_signed
    };
    g.w.deliver(&xid, &as_witness).await.is("not-settled");
    assert_eq!(g.w.row_count(&xid).await, 1);
    assert!(g.w.recovering().await);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn own_receipt_parent_unknown(pool: PgPool) {
    let g = Group::founded(pool).await;
    let xid = g.xid();
    let beyond = g.chain.clone().then(g.entry(1));
    let (entry, _) = beyond.delegate(grant(2), A, &[A, B]);
    let refused = g.w.deliver(&xid, &own_unexplained(&xid, &entry, 2)).await;
    refused.is("parent-unknown");
    assert_eq!(refused.tip(), Some(g.tip()));
    assert_eq!(g.w.row_count(&xid).await, 1);
    assert!(g.w.recovering().await);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn own_receipt_on_known_entry(pool: PgPool) {
    let mut g = Group::founded(pool).await;
    let xid = g.xid();
    let (g2, _) = found(&g.w, salt(2)).await;
    let e = replacement(&g.chain, WITNESS2);
    let by_exit = settled_by(EXIT, By::Exit, &xid, &e.0, 1, RECEIPT_TIME);
    g.import(e.clone(), &by_exit).await;
    assert!(!g.w.recovering().await);

    let known = g.w.deliver(&xid, &own_unexplained(&xid, &e.0, 1)).await;
    known.ok(200);
    assert_eq!(placed(&known), "known");
    let row = g.w.row(&xid, 1).await;
    assert_eq!(row.signer, key(EXIT));
    assert_eq!(row.label, "exit");
    assert_eq!(row.receipt.as_deref(), Some(by_exit.receipt.as_slice()));
    assert_eq!(
        g.w.read(&xid, 1).await.body,
        by_exit.to_cbor().to_cbor_data()
    );
    assert!(g.w.recovering().await);

    let (next, _) = g2.delegate(grant(1), A, &[A, B]);
    g.w.settle(&g2.xid, &next).await.is("witness-recovering");
    g.w.head(&g2.xid, None).await.is("witness-recovering");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn own_receipt_other_time(pool: PgPool) {
    let mut g = Group::founded(pool).await;
    let xid = g.xid();
    let (entry, answer) = g.extend(1).await;
    let t = settled_in(&answer).receipt.time;
    // The receipt the witness gave, delivered back, is explained.
    let same = g.w.deliver_raw(&xid, answer.body.clone()).await;
    same.ok(200);
    assert_eq!(placed(&same), "known");
    assert!(!g.w.recovering().await);

    let other = settled_by(K, By::Witness, &xid, &entry, 1, t + 1);
    let known = g.w.deliver(&xid, &other).await;
    known.ok(200);
    assert_eq!(placed(&known), "known");
    let read = g.w.read(&xid, 1).await;
    assert_eq!(settled_in(&read).receipt.time, t);
    assert_eq!(read.body, answer.body);
    assert!(g.w.recovering().await);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn own_receipt_malformed_container(pool: PgPool) {
    let mut g = Group::founded(pool).await;
    let xid = g.xid();
    let (entry, _) = g.entry(1);
    let settled = own_unexplained(&xid, &entry, 1).to_cbor();

    let extra = with_field(&settled, "note", Some(CBOR::from(1u64)));
    let no_keys = with_field(&settled, "keys", Some(CBOR::from(Vec::<CBOR>::new())));
    // The same map with its length written in two bytes: not deterministic.
    let mut loose = settled.to_cbor_data();
    assert_eq!(loose[0], 0xa5, "a map of five");
    loose.splice(0..1, [0xb8, 0x05]);
    for body in [extra.to_cbor_data(), no_keys.to_cbor_data(), loose] {
        g.w.deliver_raw(&xid, body).await.is("malformed");
    }
    assert_eq!(g.w.row_count(&xid).await, 1);
    assert!(!g.w.recovering().await);
    assert!(
        g.w.witness
            .status()
            .await
            .unwrap()
            .events
            .iter()
            .all(|e| e.cause != "unexplained-receipt")
    );
    // A request to settle and a head request under K answer as before.
    g.w.head(&xid, None).await.ok(200);
    g.extend(2).await;
    let _ = Map::new();
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn own_receipt_well_formed(pool: PgPool) {
    let g = Group::founded(pool).await;
    let xid = g.xid();
    let (entry, _) = g.entry(1);
    // The same `op` and receipt as the malformed containers, well-formed.
    g.w.deliver(&xid, &own_unexplained(&xid, &entry, 1)).await;
    assert!(g.w.recovering().await);
    g.w.end_recovery().await;
    assert!(!g.w.recovering().await);

    // An `op` that fails step 1 of §14 and whose entry bytes can be read:
    // the entry bytes of an entry at a sequence the register has no row
    // for, with something that is not a signature assertion after them.
    let beyond = g.chain.clone().then(g.entry(1));
    let (content_of, _) = beyond.delegate(grant(2), A, &[A, B]);
    let entry_bytes = content_of.content.entry_bytes();
    let mut op = vec![0xd8, 0xc8, 0x82];
    op.extend_from_slice(&entry_bytes);
    op.extend_from_slice(&[0x18, 0x2a]);
    assert!(identikey_group::Entry::decode(&op).is_err());
    let hash = content_of.content.entry_hash();
    let receipt = build::receipt(&signer(K), By::Witness, &xid, 2, &hash, RECEIPT_TIME);
    let settled = Settled {
        op,
        keys: content_of.keys(),
        by: By::Witness,
        time: RECEIPT_TIME,
        receipt,
    };
    g.w.deliver(&xid, &settled).await.is("entry-rejected");
    assert!(g.w.recovering().await);
    assert_eq!(g.w.row_count(&xid).await, 2);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn own_receipt_forged_well_formed(pool: PgPool) {
    let g = Group::founded(pool).await;
    let xid = g.xid();
    let (entry, _) = g.entry(1);
    let forged = settled_by(STRANGER, By::Witness, &xid, &entry, 1, RECEIPT_TIME);
    g.w.deliver(&xid, &forged).await.is("not-settled");
    // K's signature over another sequence, another group, and another
    // entry is not a receipt for this one either.
    let (other, _) = g.entry(2);
    let elsewhere = [
        build::receipt(
            &signer(K),
            By::Witness,
            &xid,
            5,
            &entry.content.entry_hash(),
            RECEIPT_TIME,
        ),
        build::receipt(
            &signer(K),
            By::Witness,
            &[3; 32],
            1,
            &entry.content.entry_hash(),
            RECEIPT_TIME,
        ),
        build::receipt(
            &signer(K),
            By::Witness,
            &xid,
            1,
            &other.content.entry_hash(),
            RECEIPT_TIME,
        ),
    ];
    for receipt in elsewhere {
        let settled = Settled {
            op: entry.to_bytes(),
            keys: entry.keys(),
            by: By::Witness,
            time: RECEIPT_TIME,
            receipt,
        };
        g.w.deliver(&xid, &settled).await.is("not-settled");
    }
    assert!(!g.w.recovering().await);
    assert_eq!(g.w.row_count(&xid).await, 1);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn own_receipt_claimed(pool: PgPool) {
    let mut g = Group::founded(pool).await;
    let xid = g.xid();
    let (in_chain, _) = g.extend(1).await;
    let claimed = settled_by(STRANGER, By::Witness, &xid, &in_chain, 1, RECEIPT_TIME);
    let known = g.w.deliver(&xid, &claimed).await;
    known.ok(200);
    assert_eq!(placed(&known), "known");

    let (new, _) = g.entry(2);
    let claimed = settled_by(STRANGER, By::Witness, &xid, &new, 2, RECEIPT_TIME);
    g.w.deliver(&xid, &claimed).await.is("not-settled");
    assert!(!g.w.recovering().await);
    assert_eq!(g.w.row_count(&xid).await, 2);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn unreadable_entry_with_a_tempting_sequence(pool: PgPool) {
    let g = Group::founded(pool).await;
    let xid = g.xid();
    let mut body = Map::new();
    body.insert("seq", 7u64);
    let entry = sign(
        Content {
            kind: "group.future".into(),
            body: CBOR::from(body).to_cbor_data(),
            actor: signer(A).public(),
            parents: vec![[9; 32]],
            hlc: (1_700_000_000_007, 0),
        },
        &[A, B],
    );
    assert!(identikey_group::Entry::decode(&entry.to_bytes()).is_ok());
    let refused = g.w.deliver(&xid, &own_unexplained(&xid, &entry, 7)).await;
    refused.is("parent-unknown");
    assert!(!g.w.recovering().await);
    // The same receipt at the same sequence on an entry the verifier reads
    // does start recovery: the body's `seq` then means the sequence.
    let far = Chain {
        last: [9; 32],
        state: identikey_group::State {
            seq: 6,
            ..g.chain.state.clone()
        },
        ..g.chain.clone()
    };
    let (readable, _) = far.delegate(grant(1), A, &[A, B]);
    g.w.deliver(&xid, &own_unexplained(&xid, &readable, 7))
        .await
        .is("parent-unknown");
    assert!(g.w.recovering().await);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn own_receipt_on_refused_entry(pool: PgPool) {
    let g = Group::founded(pool).await;
    let xid = g.xid();
    let (entry, _) = g.chain.delegate(grant(1), A, &[STRANGER]);
    let refused = g.w.deliver(&xid, &own_unexplained(&xid, &entry, 1)).await;
    refused.is("entry-rejected");
    assert_eq!(g.w.row_count(&xid).await, 1);
    assert!(g.w.recovering().await);
    let _ = B;
}
