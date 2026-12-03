//! Admission (profile 6.3): the operator's command, as the library function
//! the subcommand calls.

use dcbor::{CBOR, Map};
use identikey_group::{
    Entry, Settled, build,
    scenarios::{
        A, B, C, Chain, D, E, EXIT, EXIT2, OWNER, SALT, WITNESS, WITNESS2, WITNESS3, grant, key,
        member, signer, three_owners, xid as member_xid,
    },
    settle::By,
    verify::Verdict,
};
use identikey_groups::witness::{Admission, AdmitRefusal, DEFAULT_ADMIT_CAP};
use sqlx::PgPool;

use crate::{
    Group, K, NOW, RECEIPT_TIME, Refused, W, common::salt, founding_with, is_receipt_of,
    policy_entry, replacement, settled_by, settled_in, with_field,
};

/// The `Settled` of each entry of a chain, entry `i` with a receipt by
/// `signers[i]`.
fn settle_chain(chain: &Chain, signers: &[u8]) -> Vec<Settled> {
    assert_eq!(chain.entries.len(), signers.len());
    chain
        .entries
        .iter()
        .zip(signers)
        .enumerate()
        .map(|(seq, (presented, seed))| {
            let hash = Entry::decode(&presented.signed).unwrap().entry_hash;
            Settled {
                op: presented.signed.clone(),
                keys: presented.keys.clone(),
                by: By::Witness,
                time: RECEIPT_TIME,
                receipt: build::receipt(
                    &signer(*seed),
                    By::Witness,
                    &chain.xid,
                    seq as u64,
                    &hash,
                    RECEIPT_TIME,
                ),
            }
        })
        .collect()
}

fn bundle(entries: Vec<Settled>) -> Vec<u8> {
    build::bundle(entries, Vec::new(), None)
}

async fn admit(w: &W, xid: &[u8; 32], bundle: &[u8], seq: u64, entry: &[u8; 32]) -> Admission {
    w.witness
        .admit(xid, bundle, seq, entry, DEFAULT_ADMIT_CAP)
        .await
        .unwrap()
}

fn placed(answer: &crate::Answer) -> String {
    answer.text("placed").expect("a Placed map")
}

/// The log of group standard §9.2's example to sequence 5, as the
/// standard's vector `replaced-keys` builds it.
fn example_9_2() -> (Chain, Chain) {
    let g0 = three_owners(2);
    let g1 = g0.clone().then(g0.delegate(grant(1), A, &[A, B]));
    let g2 = g1.clone().then(replacement(&g1, WITNESS2));
    let g3 = g2.clone().then(g2.roster(
        Some(vec![member(D, &[OWNER]), member(E, &[OWNER])]),
        None,
        A,
        &[A, B, D, E],
    ));
    let g4 = g3
        .clone()
        .then(g3.roster(None, Some(vec![member_xid(A), member_xid(B)]), C, &[C, D]));
    let g5 = g4.clone().then(g4.delegate(grant(5), C, &[C, D]));
    (g0, g5)
}

/// The first fixture of `witness-admission`: the §9.2 example itself. The
/// witness under test holds the key that log names from sequence 2, which
/// settled the entries at 3 to 5. Its register has no row for them, so
/// admitting the log starts recovery, and the last step needs the
/// operator's act.
#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn witness_admission(pool: PgPool) {
    let w = W::with_seed(pool, WITNESS2).await;
    let (g0, g5) = example_9_2();
    let xid = g5.xid;
    let by = [WITNESS, WITNESS, WITNESS, WITNESS2, WITNESS2, WITNESS2];
    let settled = settle_chain(&g5, &by);
    let admitted = admit(&w, &xid, &bundle(settled.clone()), 5, &g5.last).await;
    assert_eq!(
        admitted,
        Admission::Admitted {
            rows: 6,
            in_office: true,
            recovering: true
        }
    );
    assert_eq!(w.row_count(&xid).await, 6);
    for (seq, seed) in by.iter().enumerate() {
        let row = w.row(&xid, seq as u64).await;
        assert_eq!(row.signer, key(*seed));
        assert_eq!(row.own, *seed == WITNESS2);
        assert_eq!(row.receipt.is_none(), row.own);
        // Each row answers with the `Settled` the bundle held.
        assert_eq!(
            w.read(&xid, seq as u64).await.body,
            settled[seq].to_cbor().to_cbor_data()
        );
    }
    assert!(w.recovering().await);

    // The second entry at sequence 1, by the dropped owners' keys and the
    // replaced witness: retired evidence.
    let (rival, _) = g0.delegate(grant(9), A, &[A, B]);
    let delivered = w
        .deliver(
            &xid,
            &settled_by(WITNESS, By::Witness, &xid, &rival, 1, RECEIPT_TIME),
        )
        .await;
    delivered.ok(200);
    assert_eq!(placed(&delivered), "ignored");
    let record = w.record(&xid).await;
    assert!(record.conflict.is_none() && record.unsupported.is_none());
    assert_eq!(
        record.tip.map(|t| (t.seq, t.entry_hash)),
        Some((5, g5.last))
    );

    let (next, _) = g5.delegate(grant(6), C, &[C, D]);
    w.settle(&xid, &next).await.is("witness-recovering");
    w.end_recovery().await;
    let answer = w.settle(&xid, &next).await;
    answer.ok(200);
    assert!(is_receipt_of(&settled_in(&answer), &w.key(), &xid, 6));
    assert!(matches!(w.verdict(&xid, None, None).await, Verdict::Accept(a) if a.seq == 6));
}

/// The reader's chain of DECISION 12: every entry settled by W, the last
/// one naming K.
fn successor_chain() -> (Chain, Chain) {
    let w = WITNESS2;
    let (f, state) = founding_with(w, SALT);
    let g0 = Chain::start(&f, state);
    let g1 = g0.clone().then(g0.delegate(grant(1), A, &[A, B]));
    let g2 = g1.clone().then(g1.delegate(grant(2), A, &[A, B]));
    let g3 = g2.clone().then(g2.roster(
        Some(vec![member(D, &[OWNER]), member(E, &[OWNER])]),
        None,
        A,
        &[A, B, D, E],
    ));
    let g4 = g3
        .clone()
        .then(g3.roster(None, Some(vec![member_xid(A), member_xid(B)]), C, &[C, D]));
    let mut policy = g4.state.policy.clone();
    policy.witness = key(K);
    let g5 = g4
        .clone()
        .then(g4.set_policy(&policy, Some(g4.state.grants.clone()), C, &[C, D]));
    assert_eq!(g5.state.grants.len(), 2);
    (g0, g5)
}

/// The second fixture of `witness-admission`: a successor that has signed
/// nothing. No receipt in the bundle is under K, so no recovery and no
/// operator's act.
#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn witness_admission_a_successor_that_has_signed_nothing(pool: PgPool) {
    let w = W::new(pool).await;
    let (g0, g5) = successor_chain();
    let xid = g5.xid;
    let settled = settle_chain(&g5, &[WITNESS2; 6]);
    let admitted = admit(&w, &xid, &bundle(settled), 5, &g5.last).await;
    assert_eq!(
        admitted,
        Admission::Admitted {
            rows: 6,
            in_office: true,
            recovering: false
        }
    );
    assert_eq!(w.row_count(&xid).await, 6);
    for seq in 0..6 {
        let row = w.row(&xid, seq).await;
        assert!(!row.own && row.signer == key(WITNESS2) && row.receipt.is_some());
    }
    assert!(!w.recovering().await);

    // At sequence 5 W is not the witness and A and B are not members.
    let (rival, _) = g0.delegate(grant(3), A, &[A, B]);
    let delivered = w
        .deliver(
            &xid,
            &settled_by(WITNESS2, By::Witness, &xid, &rival, 1, RECEIPT_TIME),
        )
        .await;
    delivered.ok(200);
    assert_eq!(placed(&delivered), "ignored");
    let record = w.record(&xid).await;
    assert!(record.conflict.is_none() && record.unsupported.is_none());
    assert!(!w.recovering().await);

    let (next, _) = g5.delegate(grant(4), C, &[C, D]);
    let answer = w.settle(&xid, &next).await;
    answer.ok(200);
    assert!(is_receipt_of(&settled_in(&answer), &w.key(), &xid, 6));
    assert_eq!(w.row(&xid, 6).await.entry_hash, next.content.entry_hash());
    assert!(matches!(w.verdict(&xid, None, None).await, Verdict::Accept(a) if a.seq == 6));
    let head = w.head(&xid, None).await;
    head.ok(200);
    assert_eq!(head.uint("seq"), Some(6));
}

/// H: witness W2, exit key X replaced by X2 at sequence 2.
fn group_h() -> (Chain, Chain) {
    let (f, state) = founding_with(WITNESS2, salt(8));
    let h0 = Chain::start(&f, state);
    let h1 = h0.clone().then(h0.delegate(grant(1), A, &[A, B]));
    let mut policy = h1.state.policy.clone();
    policy.exit = Some(key(EXIT2));
    let h2 = h1.clone().then(policy_entry(&h1, &policy));
    (h0, h2)
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn admission_with_a_head(pool: PgPool) {
    let w = W::new(pool).await;
    let (h0, h2) = group_h();
    let xid = h2.xid;
    let head = build::head(&signer(WITNESS2), &xid, 2, &h2.last, NOW, [0; 32]);
    let with_head = build::bundle(settle_chain(&h2, &[WITNESS2; 3]), Vec::new(), Some(head));
    let admitted = admit(&w, &xid, &with_head, 2, &h2.last).await;
    assert_eq!(
        admitted,
        Admission::Admitted {
            rows: 3,
            in_office: false,
            recovering: false
        }
    );
    let held = async |w: &W| {
        let head = w
            .record(&xid)
            .await
            .head
            .expect("the record holds the head");
        assert_eq!((head.seq, head.entry_hash, head.time), (2, h2.last, NOW));
    };
    held(&w).await;

    // A later settled entry is delivered.
    let (next, _) = h2.delegate(grant(2), A, &[A, B]);
    let extended = w
        .deliver(
            &xid,
            &settled_by(WITNESS2, By::Witness, &xid, &next, 3, RECEIPT_TIME),
        )
        .await;
    extended.ok(201);
    assert_eq!(placed(&extended), "chain");
    assert_eq!(w.record(&xid).await.tip.map(|t| t.seq), Some(3));
    held(&w).await;

    // A rival that is ignored: beside sequence 1, under the old exit key.
    let (retired, _) = replacement(&h0, WITNESS3);
    let ignored = w
        .deliver(
            &xid,
            &settled_by(EXIT, By::Exit, &xid, &retired, 1, RECEIPT_TIME),
        )
        .await;
    ignored.ok(200);
    assert_eq!(placed(&ignored), "ignored");
    held(&w).await;

    // A rival that makes a finding: beside sequence 1, by the witness in
    // office and two owners.
    let (rival, _) = h0.delegate(grant(9), A, &[A, B]);
    let found = w
        .deliver(
            &xid,
            &settled_by(WITNESS2, By::Witness, &xid, &rival, 1, RECEIPT_TIME),
        )
        .await;
    found.ok(201);
    assert_eq!(placed(&found), "rival");
    let record = w.record(&xid).await;
    assert_eq!(record.conflict.map(|c| c.seq), Some(1));
    assert_eq!(record.tip.map(|t| t.seq), Some(3));
    held(&w).await;
    assert!(!w.recovering().await);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn admission_with_a_head_altered_and_an_own_receipt(pool: PgPool) {
    let w = W::new(pool).await;
    let (_, h2) = group_h();
    let xid = h2.xid;
    let mut head = build::head(&signer(WITNESS2), &xid, 2, &h2.last, NOW, [0; 32]);
    head.sig[0] ^= 1;
    // The chain is H's own, every receipt by its witness; beside it, an
    // entry at sequence 1 with a receipt K signed.
    let (h0, _) = group_h();
    let (beside, _) = h0.delegate(grant(9), A, &[A, B]);
    let own = settled_by(K, By::Witness, &xid, &beside, 1, RECEIPT_TIME);
    let bundle = build::bundle(settle_chain(&h2, &[WITNESS2; 3]), vec![own], Some(head));
    let outcome = admit(&w, &xid, &bundle, 2, &h2.last).await;
    assert!(
        matches!(
            outcome,
            Admission::Refused {
                why: AdmitRefusal::NotAccepted(_),
                recovering: true
            }
        ),
        "{outcome:?}"
    );
    assert!(!w.serves(&xid).await);
    assert_eq!(w.totals().await, (0, 0));
    assert!(w.recovering().await);

    // With the altered head alone, nothing is under K: not admitted, and
    // no recovery.
    let other = W::with_seed(w.pool.clone(), K).await;
    let alone = build::bundle(settle_chain(&h2, &[WITNESS2; 3]), Vec::new(), Some(head));
    let outcome = admit(&other, &xid, &alone, 2, &h2.last).await;
    assert!(
        matches!(
            outcome,
            Admission::Refused {
                why: AdmitRefusal::NotAccepted(_),
                recovering: false
            }
        ),
        "{outcome:?}"
    );
    assert_eq!(w.totals().await, (0, 0));
    assert!(!other.recovering().await);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn admission_behind_the_entry_that_names_the_witness(pool: PgPool) {
    let w = W::new(pool).await;
    let (f, state) = founding_with(WITNESS2, SALT);
    let g0 = Chain::start(&f, state);
    let g1 = g0.clone().then(g0.delegate(grant(1), A, &[A, B]));
    let xid = g1.xid;
    let admitted = admit(
        &w,
        &xid,
        &bundle(settle_chain(&g1, &[WITNESS2; 2])),
        1,
        &g1.last,
    )
    .await;
    // `in_office: false` is what the command prints its notice from.
    assert_eq!(
        admitted,
        Admission::Admitted {
            rows: 2,
            in_office: false,
            recovering: false
        }
    );
    w.head(&xid, None).await.is("not-witness");
    let (next, _) = g1.delegate(grant(2), A, &[A, B]);
    w.settle(&xid, &next).await.is("not-witness");
    w.read(&xid, 1).await.ok(200);
    assert_eq!(w.witness.heads_signed(), 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn admission_with_a_chain_that_ends_elsewhere(pool: PgPool) {
    let w = W::new(pool).await;
    let (_, g5) = successor_chain();
    let xid = g5.xid;
    let all = settle_chain(&g5, &[WITNESS2; 6]);
    // The log cut at 4, the tip given at 5.
    let cut = bundle(all.iter().take(5).cloned().collect());
    let outcome = admit(&w, &xid, &cut, 5, &g5.last).await;
    assert!(
        matches!(
            outcome,
            Admission::Refused {
                recovering: false,
                ..
            }
        ),
        "{outcome:?}"
    );
    assert_eq!(w.totals().await, (0, 0));
    // The whole log, the tip given at 4: the chain runs past it.
    let fourth = Entry::decode(&all[4].op).unwrap().entry_hash;
    let outcome = admit(&w, &xid, &bundle(all.clone()), 4, &fourth).await;
    assert_eq!(
        outcome,
        Admission::Refused {
            why: AdmitRefusal::EndsElsewhere,
            recovering: false
        }
    );
    // The whole log with a tip that is not an entry of it.
    let outcome = admit(&w, &xid, &bundle(all), 5, &[7; 32]).await;
    assert!(
        matches!(
            outcome,
            Admission::Refused {
                recovering: false,
                ..
            }
        ),
        "{outcome:?}"
    );
    assert!(!w.serves(&xid).await);
    assert_eq!(w.totals().await, (0, 0));
    assert!(!w.recovering().await);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn admission_served_group(pool: PgPool) {
    let mut g = Group::founded(pool).await;
    g.extend(1).await;
    let xid = g.xid();
    let valid = g.w.bundle(&xid, None).await;
    let before = g.w.dump(&xid).await;
    let (tip_seq, tip_entry) = g.tip();
    let outcome = admit(&g.w, &xid, &valid, tip_seq, &tip_entry).await;
    assert_eq!(
        outcome,
        Admission::Refused {
            why: AdmitRefusal::Served,
            recovering: false
        }
    );
    assert_eq!(g.w.dump(&xid).await, before);
    assert_eq!(g.w.row_count(&xid).await, 2);
    assert!(!g.w.recovering().await);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn admission_malformed_bundle(pool: PgPool) {
    let w = W::new(pool).await;
    let (h0, h2) = group_h();
    let xid = h2.xid;
    let settled = settle_chain(&h2, &[WITNESS2; 3]);
    let (beside, _) = h0.delegate(grant(9), A, &[A, B]);
    let own = settled_by(K, By::Witness, &xid, &beside, 1, RECEIPT_TIME);

    // One `Settled` has an unknown key; another holds a receipt under K.
    let mut m = Map::new();
    m.insert("v", 1u64);
    m.insert(
        "entries",
        CBOR::from(vec![
            with_field(&settled[0].to_cbor(), "extra", Some(CBOR::from(1u64))),
            settled[1].to_cbor(),
            settled[2].to_cbor(),
        ]),
    );
    m.insert("rival", CBOR::from(vec![own.to_cbor()]));
    let malformed = CBOR::from(m).to_cbor_data();
    assert_eq!(
        admit(&w, &xid, &malformed, 2, &h2.last).await,
        Admission::NotWellFormed
    );
    assert_eq!(w.totals().await, (0, 0));
    assert!(!w.recovering().await);
    // Over the cap, and not CBOR at all: the same.
    let well_formed = build::bundle(settled.clone(), vec![own.clone()], None);
    assert_eq!(
        w.witness
            .admit(&xid, &well_formed, 2, &h2.last, 16)
            .await
            .unwrap(),
        Admission::NotWellFormed
    );
    assert_eq!(
        admit(&w, &xid, &[0xff, 0x00], 2, &h2.last).await,
        Admission::NotWellFormed
    );
    assert!(!w.recovering().await);

    // Well-formed, holding that receipt, and not ending at the tip given.
    let h1_hash = Entry::decode(&settled[1].op).unwrap().entry_hash;
    let outcome = admit(&w, &xid, &well_formed, 1, &h1_hash).await;
    assert!(
        matches!(
            outcome,
            Admission::Refused {
                recovering: true,
                ..
            }
        ),
        "{outcome:?}"
    );
    assert!(!w.serves(&xid).await);
    assert_eq!(w.totals().await, (0, 0));
    assert!(w.recovering().await);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn admission_own_receipt(pool: PgPool) {
    let w = W::new(pool).await;
    let (f, state) = founding_with(K, salt(9));
    let h0 = Chain::start(&f, state);
    let h1 = h0.clone().then(h0.delegate(grant(1), A, &[A, B]));
    let h2 = h1.clone().then(h1.delegate(grant(2), A, &[A, B]));
    let xid = h2.xid;
    let settled = settle_chain(&h2, &[K; 3]);
    let admitted = admit(&w, &xid, &bundle(settled.clone()), 2, &h2.last).await;
    assert_eq!(
        admitted,
        Admission::Admitted {
            rows: 3,
            in_office: true,
            recovering: true
        }
    );
    for seq in 0..3u64 {
        let row = w.row(&xid, seq).await;
        assert!(row.own && row.signer == w.key() && row.receipt.is_none());
        assert_eq!(row.time, RECEIPT_TIME);
        assert_eq!(
            w.read(&xid, seq).await.body,
            settled[seq as usize].to_cbor().to_cbor_data()
        );
    }
    assert!(w.recovering().await);
    let (next, _) = h2.delegate(grant(3), A, &[A, B]);
    w.settle(&xid, &next).await.is("witness-recovering");
    w.head(&xid, None).await.is("witness-recovering");
    w.end_recovery().await;
    w.settle(&xid, &next).await.ok(200);
    let _ = B;
}
