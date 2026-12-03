//! Signing a head (profile 6.6).

use identikey_group::{
    build,
    scenarios::{A, B, EXIT, EXIT2, WITNESS2, grant, key, signer},
    settle::By,
    verify::Verdict,
};
use identikey_groups::witness::Point;
use sqlx::PgPool;

use crate::{
    Answer, Group, NOW, RECEIPT_TIME, Refused, acting_at, common::salt, found, own_unexplained,
    policy_entry, replacement, settled_by,
};

fn named(head: &Answer) -> (u64, [u8; 32]) {
    (
        head.uint("seq").unwrap(),
        head.get("entry")
            .unwrap()
            .as_byte_string()
            .unwrap()
            .try_into()
            .unwrap(),
    )
}

fn bytes<const N: usize>(head: &Answer, key: &str) -> [u8; N] {
    head.get(key)
        .unwrap()
        .as_byte_string()
        .unwrap()
        .try_into()
        .unwrap()
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn head_tip(pool: PgPool) {
    let mut g = Group::founded(pool).await;
    g.extend(1).await;
    g.extend(2).await;
    let nonce = [0x4e; 32];
    g.w.set_clock(NOW + 7);
    let head = g.w.head(&g.xid(), Some(nonce)).await;
    head.ok(200);
    assert_eq!(named(&head), g.tip());
    assert_eq!(named(&head).0, 2);
    assert_eq!(bytes::<32>(&head, "nonce"), nonce);
    assert_eq!(head.uint("time"), Some(NOW + 7));
    // It is the head of §10 under K: the same bytes the standard's builder
    // signs, and one the verifier accepts with the chain, for that nonce.
    let expected = build::head(
        &signer(g.w.seed),
        &g.xid(),
        2,
        &g.chain.last,
        NOW + 7,
        nonce,
    );
    assert_eq!(bytes::<64>(&head, "sig"), expected.sig);
    match g.w.verdict(&g.xid(), Some(head.cbor()), Some(nonce)).await {
        Verdict::Accept(accepted) => {
            assert_eq!((accepted.seq, accepted.entry_hash), g.tip());
            assert!(accepted.head.is_some());
        }
        other => panic!("the verifier did not accept the head: {}", other.name()),
    }
    // Another nonce is not answered by it.
    assert!(!matches!(
        g.w.verdict(&g.xid(), Some(head.cbor()), Some([1; 32]))
            .await,
        Verdict::Accept(_)
    ));
    assert_eq!(g.w.witness.heads_signed(), 1);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn head_no_nonce(pool: PgPool) {
    let g = Group::founded(pool).await;
    let head = g.w.head(&g.xid(), None).await;
    head.ok(200);
    assert_eq!(bytes::<32>(&head, "nonce"), [0u8; 32]);
    assert_eq!(named(&head), g.tip());
    assert!(matches!(
        g.w.verdict(&g.xid(), Some(head.cbor()), None).await,
        Verdict::Accept(_)
    ));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn head_never_earlier(pool: PgPool) {
    let mut g = Group::founded(pool).await;
    let xid = g.xid();
    let head_is_tip = async |g: &Group| {
        let head = g.w.head(&g.xid(), None).await;
        head.ok(200);
        assert_eq!(named(&head), g.tip());
        let highest: i64 =
            sqlx::query_scalar("SELECT max(seq) FROM group_witness_rows WHERE xid = $1")
                .bind(g.xid().as_slice())
                .fetch_one(&g.w.pool)
                .await
                .unwrap();
        assert_eq!(named(&head).0, u64::try_from(highest).unwrap());
    };
    head_is_tip(&g).await;
    // A settlement.
    g.extend(1).await;
    head_is_tip(&g).await;
    // An entry that replaces the exit key, settled here.
    let mut policy = g.chain.state.policy.clone();
    policy.exit = Some(key(EXIT2));
    let before_exit = g.chain.clone();
    g.settle(policy_entry(&before_exit, &policy)).await;
    head_is_tip(&g).await;
    // A delivery that extends the chain: an entry K settled elsewhere would
    // start recovery, so this one is settled here and delivered again
    // (`known`), and then a refused request and a refused delivery.
    let (settled_here, answer) = g.extend(2).await;
    let known = g.w.deliver_raw(&xid, answer.body.clone()).await;
    known.ok(200);
    assert_eq!(known.text("placed").as_deref(), Some("known"));
    head_is_tip(&g).await;
    let (open, _) = g.chain.delegate(grant(3), A, &[A]);
    g.w.settle(&xid, &open).await.is("not-approved");
    head_is_tip(&g).await;
    let (unsettled, _) = g.entry(4);
    g.w.deliver(
        &xid,
        &settled_by(
            WITNESS2,
            By::Witness,
            &xid,
            &unsettled,
            g.chain.seq(),
            RECEIPT_TIME,
        ),
    )
    .await
    .is("not-settled");
    head_is_tip(&g).await;
    // A rival that is ignored: a witness-only replacement beside the entry
    // at sequence 2, with a receipt under the exit key that entry replaced.
    let (rival, _) = replacement(&before_exit, WITNESS2);
    let ignored =
        g.w.deliver(
            &xid,
            &settled_by(EXIT, By::Exit, &xid, &rival, 2, RECEIPT_TIME),
        )
        .await;
    ignored.ok(200);
    assert_eq!(ignored.text("placed").as_deref(), Some("ignored"));
    head_is_tip(&g).await;
    // One more settlement, and a repeated request for an earlier one.
    g.extend(5).await;
    g.w.settle(&xid, &settled_here).await.ok(200);
    head_is_tip(&g).await;
    // A delivery that extends the chain. Its receipt is under K and is new
    // to the register, so K is in recovery until the operator ends it; the
    // head returned after that names the delivered entry.
    g.start_recovery_by_delivery(6).await;
    g.w.head(&xid, None).await.is("witness-recovering");
    g.w.end_recovery().await;
    head_is_tip(&g).await;
    let _ = B;
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn head_after_replacement(pool: PgPool) {
    let mut g = Group::founded(pool).await;
    let next = replacement(&g.chain, WITNESS2);
    g.settle(next).await;
    g.w.head(&g.xid(), None).await.is("not-witness");
    assert_eq!(g.w.witness.heads_signed(), 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn head_recovery_race(pool: PgPool) {
    let a = Group::founded(pool).await;
    let (b, _) = found(&a.w, salt(2)).await;
    // The delivery in A that starts recovery, made while the head request
    // in B is between its gates and its signature.
    let (entry, _) = a.entry(1);
    let unexplained = own_unexplained(&a.xid(), &entry, 1);
    let other = a.w.restart().await;
    let a_xid = a.xid();
    let racing = a.w.probed(acting_at(Point::HeadGatesPassed, move || {
        let app = other.app.clone();
        let body = unexplained.to_cbor().to_cbor_data();
        async move {
            let delivered = crate::W::call_on(
                &app,
                &format!("/groups/{}/entries", crate::b58(&a_xid)),
                body,
            )
            .await;
            assert_eq!(delivered.status.as_u16(), 201);
        }
    }));
    let before = racing.witness.heads_signed();
    racing.head(&b.xid, None).await.is("witness-recovering");
    assert_eq!(racing.witness.heads_signed(), before);
    assert!(racing.recovering().await);
    // And it stays so for every later head, in either group.
    a.w.head(&b.xid, None).await.is("witness-recovering");
    a.w.head(&a.xid(), None).await.is("witness-recovering");
    assert_eq!(a.w.witness.heads_signed(), 0);
}
