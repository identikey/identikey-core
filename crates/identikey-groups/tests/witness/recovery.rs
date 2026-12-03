//! Recovery (profile 6.10).

use identikey_group::{
    scenarios::{A, B, Chain, EXIT, WITNESS2, grant},
    settle::By,
};
use identikey_groups::witness::{AdminError, Point};
use sqlx::PgPool;

use crate::{
    Group, K, RECEIPT_TIME, Refused, W, acting_at, b58, common::salt, found, founding_with,
    own_unexplained, replacement, settled_by,
};

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn recovery_founding(pool: PgPool) {
    let mut a = Group::founded(pool).await;
    a.start_recovery_by_delivery(1).await;
    let (signed, state) = founding_with(K, salt(2));
    let b = Chain::start(&signed, state);
    let rows = a.w.totals().await;
    a.w.settle(&b.xid, &signed).await.is("witness-recovering");
    assert!(!a.w.serves(&b.xid).await);
    assert_eq!(a.w.totals().await, rows);
    // Once the operator ends it, the same entry founds the group.
    a.w.end_recovery().await;
    a.w.settle(&b.xid, &signed).await.ok(200);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn recovery_race(pool: PgPool) {
    let a = Group::founded(pool).await;
    let (b, _) = found(&a.w, salt(2)).await;
    let (entry, _) = a.entry(1);
    let unexplained = own_unexplained(&a.xid(), &entry, 1);
    let other = a.w.restart().await;
    let a_xid = a.xid();
    // K enters recovery through a delivery in A while the settlement in B
    // is past its gates and has not written.
    let racing = a.w.probed(acting_at(Point::SettleGatesPassed, move || {
        let app = other.app.clone();
        let body = unexplained.to_cbor().to_cbor_data();
        async move {
            let delivered =
                W::call_on(&app, &format!("/groups/{}/entries", b58(&a_xid)), body).await;
            assert_eq!(delivered.status.as_u16(), 201);
        }
    }));
    let made = racing.witness.signatures_made();
    let (in_b, _) = b.delegate(grant(1), A, &[A, B]);
    racing.settle(&b.xid, &in_b).await.is("witness-recovering");
    assert_eq!(racing.row_count(&b.xid).await, 1);
    assert_eq!(racing.record(&b.xid).await.tip.map(|t| t.seq), Some(0));
    assert_eq!(racing.witness.signatures_made(), made);
    assert!(racing.recovering().await);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn recovery_exit_only(pool: PgPool) {
    let mut g = Group::founded(pool).await;
    g.start_recovery_by_delivery(1).await;
    let xid = g.xid();
    let next = replacement(&g.chain, WITNESS2);
    g.w.settle(&xid, &next.0).await.is("witness-recovering");
    let by_exit = settled_by(EXIT, By::Exit, &xid, &next.0, 2, RECEIPT_TIME);
    g.import(next, &by_exit).await;
    assert_eq!(g.w.row(&xid, 2).await.label, "exit");
    // The group has moved on to another witness; K is still in recovery.
    assert!(g.w.recovering().await);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn recovery_not_left_by_import(pool: PgPool) {
    let mut g = Group::founded(pool).await;
    let xid = g.xid();
    let (g2, _) = found(&g.w, salt(2)).await;
    g.extend(1).await;
    // K signed E2 and E3 outside this register. E2 is delivered; E3's
    // receipt has been shown to nobody.
    let e2 = g.entry(2);
    let e2_settled = own_unexplained(&xid, &e2.0, 2);
    g.import(e2, &e2_settled).await;
    assert!(g.w.recovering().await);
    let heads = g.w.witness.heads_signed();
    let rows = g.w.row_count(&xid).await;

    // Another approved entry whose parent is E2: the place E3 holds.
    let (other, _) = g.entry(4);
    g.w.settle(&xid, &other).await.is("witness-recovering");
    g.w.head(&xid, None).await.is("witness-recovering");
    g.w.head(&g2.xid, None).await.is("witness-recovering");
    for seq in 0..3 {
        g.w.read(&xid, seq).await.ok(200);
    }
    // Deliveries that write imported rows, in the other group.
    let next = replacement(&g2, WITNESS2);
    let delivered =
        g.w.deliver(
            &g2.xid,
            &settled_by(EXIT, By::Exit, &g2.xid, &next.0, 1, RECEIPT_TIME),
        )
        .await;
    delivered.ok(201);
    assert_eq!(delivered.text("placed").as_deref(), Some("chain"));
    // One statement of the two changes nothing.
    for (complete, sole) in [(true, false), (false, true), (false, false)] {
        assert!(matches!(
            g.w.witness.end_recovery(complete, sole, None).await,
            Err(AdminError::StatementsMissing)
        ));
    }
    g.w.settle(&xid, &other).await.is("witness-recovering");
    g.w.head(&xid, None).await.is("witness-recovering");

    assert!(!g.w.has_row(&xid, 3).await);
    assert_eq!(g.w.row_count(&xid).await, rows);
    assert_eq!(g.w.witness.heads_signed(), heads);
    assert!(g.w.recovering().await);
    let events = g.w.witness.status().await.unwrap().events;
    assert_eq!(events.last().map(|e| e.kind.as_str()), Some("started"));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn recovery_still_reads(pool: PgPool) {
    let mut g = Group::founded(pool).await;
    let xid = g.xid();
    let (entry, before) = g.extend(1).await;
    g.start_recovery_by_delivery(2).await;
    let read = g.w.read(&xid, 1).await;
    read.ok(200);
    assert_eq!(read.body, before.body);
    let again = g.w.settle(&xid, &entry).await;
    again.ok(200);
    assert_eq!(again.body, before.body);
    // And the founding entry's.
    g.w.settle(&xid, &g.founding).await.ok(200);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn operator_starts_recovery(pool: PgPool) {
    let g = Group::founded(pool).await;
    assert!(!g.w.recovering().await);
    g.w.witness
        .start_recovery(Some("restored from a backup"))
        .await
        .unwrap();
    let (entry, _) = g.entry(1);
    g.w.settle(&g.xid(), &entry).await.is("witness-recovering");
    g.w.head(&g.xid(), None).await.is("witness-recovering");
    assert_eq!(g.w.row_count(&g.xid()).await, 1);
    let status = g.w.witness.status().await.unwrap();
    assert_eq!(status.recovering, Some(true));
    let last = status.events.last().unwrap();
    assert_eq!(
        (
            last.kind.as_str(),
            last.cause.as_str(),
            last.note.as_deref()
        ),
        ("started", "operator", Some("restored from a backup"))
    );
    // Another process over the same register sees it at once.
    let other = g.w.restart().await;
    other
        .settle(&g.xid(), &entry)
        .await
        .is("witness-recovering");
    g.w.end_recovery().await;
    other.settle(&g.xid(), &entry).await.ok(200);
}
