//! The register: what the store refuses whatever the code does, the
//! database settings a witness needs, and what a stop leaves behind.

use identikey_group::{
    scenarios::{A, B, Chain, WITNESS2, grant},
    settle::By,
    stored::StoredTip,
};
use identikey_groups::witness::{
    AdminError, DEFAULT_ADMIT_CAP, DbSettings, KeySource, MountError, Point, Witness,
};
use sqlx::PgPool;

use crate::{
    Group, K, RECEIPT_TIME, Refused, W, b58, common::salt, field, founding_with, settled_by,
};

/// Insert a copy of the row at sequence 1 at another place, straight into
/// the table.
async fn insert_copy(
    pool: &PgPool,
    xid: &[u8; 32],
    seq: i64,
    entry_hash: [u8; 32],
    prev_seq: Option<i64>,
    parent: Option<[u8; 32]>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO group_witness_rows
             (xid, seq, entry_hash, prev_seq, parent, time, signer, label, own, receipt, op, keys)
         SELECT xid, $2, $3, $4, $5, time, signer, label, own, receipt, op, keys
         FROM group_witness_rows WHERE xid = $1 AND seq = 1",
    )
    .bind(xid.as_slice())
    .bind(seq)
    .bind(entry_hash.as_slice())
    .bind(prev_seq)
    .bind(parent.map(|p| p.to_vec()))
    .execute(pool)
    .await
    .map(|_| ())
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn two_rows_at_one_sequence_are_refused_by_the_store(pool: PgPool) {
    let mut g = Group::founded(pool.clone()).await;
    let founding = g.chain.last;
    g.extend(1).await;
    let before = g.w.dump(&g.xid()).await;
    // Another entry at sequence 1, naming the founding row as the row
    // before it: everything a real second decision would hold.
    let second = insert_copy(&pool, &g.xid(), 1, [9; 32], Some(0), Some(founding)).await;
    assert!(second.is_err());
    // The same entry hash at another sequence is refused too.
    let again = insert_copy(
        &pool,
        &g.xid(),
        2,
        g.chain.last,
        Some(1),
        Some(g.chain.last),
    )
    .await;
    assert!(again.is_err());
    assert_eq!(g.w.dump(&g.xid()).await, before);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn a_row_cannot_be_changed_or_removed(pool: PgPool) {
    let mut g = Group::founded(pool.clone()).await;
    g.extend(1).await;
    let before = g.w.dump(&g.xid()).await;
    let xid = g.xid();
    for statement in [
        "UPDATE group_witness_rows SET time = '\\x0000000000000001' WHERE xid = $1 AND seq = 1",
        "UPDATE group_witness_rows SET entry_hash = sha256('x') WHERE xid = $1 AND seq = 1",
        "UPDATE group_witness_rows SET own = false, receipt = sha512('x') WHERE xid = $1 AND seq = 1",
        "DELETE FROM group_witness_rows WHERE xid = $1 AND seq = 1",
        "DELETE FROM group_witness_rows WHERE xid = $1",
        "DELETE FROM group_witness_groups WHERE xid = $1",
    ] {
        let done = sqlx::query(statement)
            .bind(xid.as_slice())
            .execute(&pool)
            .await;
        assert!(done.is_err(), "{statement}");
    }
    for statement in [
        "TRUNCATE group_witness_rows",
        "TRUNCATE group_witness_groups CASCADE",
    ] {
        assert!(
            sqlx::query(statement).execute(&pool).await.is_err(),
            "{statement}"
        );
    }
    assert_eq!(g.w.dump(&xid).await, before);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn a_row_with_no_row_before_it_is_refused_by_the_store(pool: PgPool) {
    let mut g = Group::founded(pool.clone()).await;
    g.extend(1).await;
    let xid = g.xid();
    let before = g.w.dump(&xid).await;
    // Naming sequence 2, which has no row.
    assert!(
        insert_copy(&pool, &xid, 3, [9; 32], Some(2), Some([8; 32]))
            .await
            .is_err()
    );
    // A null predecessor sequence with a parent: SQL would call the check
    // unknown and the foreign key unmatched-but-partial, and let it by.
    assert!(
        insert_copy(&pool, &xid, 3, [9; 32], None, Some([8; 32]))
            .await
            .is_err()
    );
    assert!(
        insert_copy(&pool, &xid, 3, [9; 32], None, Some(g.chain.last))
            .await
            .is_err()
    );
    // No predecessor at all, at a sequence that is not 0.
    assert!(
        insert_copy(&pool, &xid, 3, [9; 32], None, None)
            .await
            .is_err()
    );
    // The right sequence, the wrong parent.
    assert!(
        insert_copy(&pool, &xid, 2, [9; 32], Some(1), Some([8; 32]))
            .await
            .is_err()
    );
    // And a predecessor that is not the sequence before.
    assert!(
        insert_copy(&pool, &xid, 3, [9; 32], Some(1), Some(g.chain.last))
            .await
            .is_err()
    );
    assert_eq!(g.w.dump(&xid).await, before);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn unsafe_database_settings(pool: PgPool) {
    let (signed, state) = founding_with(WITNESS2, salt(1));
    let chain = Chain::start(&signed, state);
    let bundle = identikey_group::build::bundle(
        vec![settled_by(
            WITNESS2,
            By::Witness,
            &chain.xid,
            &signed,
            0,
            RECEIPT_TIME,
        )],
        Vec::new(),
        None,
    );
    let unsafe_settings = [
        DbSettings {
            fsync: "off".into(),
            full_page_writes: "on".into(),
        },
        DbSettings {
            fsync: "on".into(),
            full_page_writes: "off".into(),
        },
    ];
    for settings in unsafe_settings {
        let mounted = Witness::mount(
            pool.clone(),
            KeySource::Loaded([K; 32]),
            Some(settings.clone()),
        )
        .await;
        assert!(matches!(mounted, Err(MountError::Unsafe(_))));

        let operator = Witness::for_operator(pool.clone(), &[K; 32], Some(settings));
        assert!(matches!(
            operator.start_recovery(None).await,
            Err(AdminError::Unsafe(_))
        ));
        assert!(matches!(
            operator.end_recovery(true, true, None).await,
            Err(AdminError::Unsafe(_))
        ));
        assert!(matches!(
            operator
                .admit(&chain.xid, &bundle, 0, &chain.last, DEFAULT_ADMIT_CAP)
                .await,
            Err(AdminError::Unsafe(_))
        ));
        // Reading is not refused.
        let status = operator.status().await.unwrap();
        assert_eq!((status.recovering, status.groups), (None, 0));
        assert!(status.events.is_empty());
    }
    // No witness table was changed.
    for count in [
        "SELECT count(*) FROM group_witness_keys",
        "SELECT count(*) FROM group_witness_groups",
        "SELECT count(*) FROM group_witness_rows",
        "SELECT count(*) FROM group_witness_recovery_events",
    ] {
        let n: i64 = sqlx::query_scalar(count).fetch_one(&pool).await.unwrap();
        assert_eq!(n, 0, "{count}");
    }
    // The database the tests run on is one a witness accepts, and the same
    // commands run on it.
    let w = W::new(pool).await;
    assert!(matches!(
        w.witness
            .admit(&chain.xid, &bundle, 0, &chain.last, DEFAULT_ADMIT_CAP)
            .await,
        Ok(identikey_groups::witness::Admission::Admitted { rows: 1, .. })
    ));
}

/// The tip three ways: the highest row, the head's, and the record's.
async fn tips(w: &W, xid: &[u8; 32]) -> ((u64, [u8; 32]), (u64, [u8; 32]), StoredTip) {
    let row = sqlx::query_as::<_, (i64, Vec<u8>)>(
        "SELECT seq, entry_hash FROM group_witness_rows WHERE xid = $1 ORDER BY seq DESC LIMIT 1",
    )
    .bind(xid.as_slice())
    .fetch_one(&w.pool)
    .await
    .unwrap();
    let head = w.head(xid, None).await;
    head.ok(200);
    let named = (
        head.uint("seq").unwrap(),
        head.get("entry")
            .unwrap()
            .as_byte_string()
            .unwrap()
            .try_into()
            .unwrap(),
    );
    (
        (u64::try_from(row.0).unwrap(), row.1.try_into().unwrap()),
        named,
        w.record(xid).await.tip.unwrap(),
    )
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn settle_row_is_one_write(pool: PgPool) {
    let g = Group::founded(pool).await;
    let xid = g.xid();
    let parent = g.tip();
    let (entry, _) = g.entry(1);
    let hash = entry.content.entry_hash();

    // Stopped before the write, and after the row is inserted and before
    // the commit: no row, and the tip is the parent in every place.
    for point in [Point::SettleGatesPassed, Point::SettleRowInserted] {
        g.w.stopping_at(point)
            .settle(&xid, &entry)
            .await
            .is("unavailable");
        let after = g.w.restart().await;
        assert!(!after.has_row(&xid, 1).await, "{point:?}");
        let (row, head, record) = tips(&after, &xid).await;
        assert_eq!(row, parent);
        assert_eq!(head, parent);
        assert_eq!((record.seq, record.entry_hash), parent);
        assert_eq!(after.witness.signatures_made(), 1, "the head alone");
    }

    // Stopped after the commit and before the receipt: the row exists, and
    // the tip, the state at the tip, and the record's tip are all at it.
    let stopped = g.w.stopping_at(Point::SettleCommitted);
    let made = stopped.witness.signatures_made();
    stopped.settle(&xid, &entry).await.is("unavailable");
    assert_eq!(stopped.witness.signatures_made(), made);
    let after = g.w.restart().await;
    assert!(after.has_row(&xid, 1).await);
    let (row, head, record) = tips(&after, &xid).await;
    assert_eq!(row, (1, hash));
    assert_eq!(head, (1, hash));
    assert_eq!((record.seq, record.entry_hash), (1, hash));
    // The state at the tip is the state after the entry: an entry checked
    // against it, whose parent is the entry, is settled at sequence 2.
    let chain = g.chain.clone().then(g.entry(1));
    let (next, _) = chain.delegate(grant(2), A, &[A, B]);
    let answer = after.settle(&xid, &next).await;
    answer.ok(200);
    assert_eq!(
        after.row(&xid, 2).await.entry_hash,
        next.content.entry_hash()
    );
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn witness_no_partial_chain(pool: PgPool) {
    let w = W::new(pool).await;
    // H names another witness, which settled every entry of it.
    let (signed, state) = founding_with(WITNESS2, salt(7));
    let h0 = Chain::start(&signed, state);
    let first = h0.delegate(grant(1), A, &[A, B]);
    let h1 = h0.clone().then(first.clone());
    let second = h1.delegate(grant(2), A, &[A, B]);
    let h = h0.xid;
    let settled = [
        settled_by(WITNESS2, By::Witness, &h, &signed, 0, RECEIPT_TIME),
        settled_by(WITNESS2, By::Witness, &h, &first.0, 1, RECEIPT_TIME),
        settled_by(WITNESS2, By::Witness, &h, &second.0, 2, RECEIPT_TIME),
    ];
    for _ in 0..2 {
        w.settle(&h, &first.0).await.is("unknown-group");
        w.settle(&h, &second.0).await.is("unknown-group");
        w.head(&h, None).await.is("unknown-group");
        for item in &settled {
            w.deliver(&h, item).await.is("unknown-group");
        }
        for seq in 0..3 {
            w.read(&h, seq).await.is("unknown-group");
        }
        // Its founding entry is not the witness's to settle either.
        w.settle(&h, &signed).await.is("not-witness");
    }
    assert!(!w.serves(&h).await);
    assert_eq!(w.row_count(&h).await, 0);
    assert_eq!(w.totals().await, (0, 0));
    assert!(!w.recovering().await);
    assert_eq!(w.witness.signatures_made(), 0);
    let error = w.read(&h, 0).await;
    assert!(field(&error.cbor(), "tip").is_none());
    let _ = b58(&h);
}
