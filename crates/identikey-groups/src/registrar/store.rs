//! The registrar's rows (migration `0011_group_registrar.sql`) and its
//! advisory locks.
//!
//! Every function takes the connection of the caller's transaction. A
//! writer takes the group's turn first and reads only afterwards.

use sqlx::PgConnection;

/// Advisory-lock class of a group's turn at the registrar. The witness uses
/// a class of its own, so the two roles never wait on each other.
pub const GROUP_LOCK_CLASS: i32 = 0x4947_5201; // "IGR", 1
/// Advisory-lock class of the founding pool's turn. A class of its own, so
/// no group's id can ever be the pool.
pub const POOL_LOCK_CLASS: i32 = 0x4947_5202; // "IGR", 2

/// The id of a group's turn: the first four bytes of its XID. Two groups
/// whose ids collide wait for each other and nothing else.
pub fn group_lock_id(xid: &[u8; 32]) -> i32 {
    let [a, b, c, d, ..] = *xid;
    i32::from_be_bytes([a, b, c, d])
}

/// Take the group's turn, waiting for it. Held to the end of the
/// transaction.
pub(super) async fn lock_group(conn: &mut PgConnection, xid: &[u8; 32]) -> sqlx::Result<()> {
    sqlx::query!(
        "SELECT pg_advisory_xact_lock($1, $2)",
        GROUP_LOCK_CLASS,
        group_lock_id(xid)
    )
    .fetch_one(conn)
    .await?;
    Ok(())
}

/// Take the group's turn if it is free. Never waits.
pub(super) async fn try_lock_group(conn: &mut PgConnection, xid: &[u8; 32]) -> sqlx::Result<bool> {
    let got = sqlx::query_scalar!(
        r#"SELECT pg_try_advisory_xact_lock($1, $2) AS "got!""#,
        GROUP_LOCK_CLASS,
        group_lock_id(xid)
    )
    .fetch_one(conn)
    .await?;
    Ok(got)
}

/// Take the founding pool's turn. Only ever taken after the caller's own
/// group's turn, and nothing that holds it takes a group's turn.
pub(super) async fn lock_pool(conn: &mut PgConnection) -> sqlx::Result<()> {
    sqlx::query!("SELECT pg_advisory_xact_lock($1, 0)", POOL_LOCK_CLASS)
        .fetch_one(conn)
        .await?;
    Ok(())
}

/// A row of `group_registrar_entries`.
pub(super) struct EntryRow {
    pub entry_hash: Vec<u8>,
    pub seq: i64,
    pub unreadable: bool,
    pub settled: Vec<u8>,
}

/// A row of `group_registrar_proposals`.
pub(super) struct ProposalRow {
    pub seq: i64,
    pub parent: Option<Vec<u8>>,
    pub op: Vec<u8>,
    pub keys: Vec<u8>,
    pub approved: bool,
    pub exp: Option<i64>,
}

/// Whether the registrar holds anything for the XID: a row in either table.
pub(super) async fn holds(conn: &mut PgConnection, xid: &[u8; 32]) -> sqlx::Result<bool> {
    let held = sqlx::query_scalar!(
        r#"SELECT (EXISTS (SELECT 1 FROM group_registrar_entries WHERE xid = $1)
                OR EXISTS (SELECT 1 FROM group_registrar_proposals WHERE xid = $1)) AS "held!""#,
        xid.as_slice()
    )
    .fetch_one(conn)
    .await?;
    Ok(held)
}

/// The served chain, from sequence 0.
pub(super) async fn chain(conn: &mut PgConnection, xid: &[u8; 32]) -> sqlx::Result<Vec<EntryRow>> {
    sqlx::query_as!(
        EntryRow,
        "SELECT entry_hash, seq, unreadable, settled FROM group_registrar_entries
         WHERE xid = $1 AND in_chain ORDER BY seq",
        xid.as_slice()
    )
    .fetch_all(conn)
    .await
}

/// Every stored rival, ordered by sequence and then by entry hash.
pub(super) async fn rivals(conn: &mut PgConnection, xid: &[u8; 32]) -> sqlx::Result<Vec<EntryRow>> {
    sqlx::query_as!(
        EntryRow,
        "SELECT entry_hash, seq, unreadable, settled FROM group_registrar_entries
         WHERE xid = $1 AND NOT in_chain ORDER BY seq, entry_hash",
        xid.as_slice()
    )
    .fetch_all(conn)
    .await
}

/// The tip: the last entry of the served chain, as `(seq, entry_hash)`.
pub(super) async fn tip(
    conn: &mut PgConnection,
    xid: &[u8; 32],
) -> sqlx::Result<Option<(i64, Vec<u8>)>> {
    let row = sqlx::query!(
        "SELECT seq, entry_hash FROM group_registrar_entries
         WHERE xid = $1 AND in_chain ORDER BY seq DESC LIMIT 1",
        xid.as_slice()
    )
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|r| (r.seq, r.entry_hash)))
}

/// The entry held under this hash, in the chain or as a rival.
pub(super) async fn entry(
    conn: &mut PgConnection,
    xid: &[u8; 32],
    entry_hash: &[u8; 32],
) -> sqlx::Result<Option<EntryRow>> {
    sqlx::query_as!(
        EntryRow,
        "SELECT entry_hash, seq, unreadable, settled FROM group_registrar_entries
         WHERE xid = $1 AND entry_hash = $2",
        xid.as_slice(),
        entry_hash.as_slice()
    )
    .fetch_optional(conn)
    .await
}

pub(super) struct NewEntry<'a> {
    pub xid: &'a [u8; 32],
    pub entry_hash: &'a [u8; 32],
    pub seq: i64,
    pub parent: Option<&'a [u8; 32]>,
    pub in_chain: bool,
    pub unreadable: bool,
    pub settled: &'a [u8],
}

pub(super) async fn insert_entry(conn: &mut PgConnection, e: NewEntry<'_>) -> sqlx::Result<()> {
    sqlx::query!(
        "INSERT INTO group_registrar_entries
             (xid, entry_hash, seq, parent, in_chain, unreadable, settled)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
        e.xid.as_slice(),
        e.entry_hash.as_slice(),
        e.seq,
        e.parent.map(|p| p.as_slice()),
        e.in_chain,
        e.unreadable,
        e.settled
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// The proposal held under this hash.
pub(super) async fn proposal(
    conn: &mut PgConnection,
    xid: &[u8; 32],
    entry_hash: &[u8; 32],
) -> sqlx::Result<Option<ProposalRow>> {
    sqlx::query_as!(
        ProposalRow,
        "SELECT seq, parent, op, keys, approved, exp
         FROM group_registrar_proposals WHERE xid = $1 AND entry_hash = $2",
        xid.as_slice(),
        entry_hash.as_slice()
    )
    .fetch_optional(conn)
    .await
}

/// The proposals with this parent whose `exp` has not passed, ordered by
/// entry hash: the list of profile 5.6 when `parent` is the tip, and the
/// founding proposal when it is `None`.
pub(super) async fn live_proposals(
    conn: &mut PgConnection,
    xid: &[u8; 32],
    parent: Option<&[u8]>,
    now: i64,
) -> sqlx::Result<Vec<ProposalRow>> {
    sqlx::query_as!(
        ProposalRow,
        "SELECT seq, parent, op, keys, approved, exp
         FROM group_registrar_proposals
         WHERE xid = $1 AND parent IS NOT DISTINCT FROM $2 AND (exp IS NULL OR exp >= $3)
         ORDER BY entry_hash",
        xid.as_slice(),
        parent,
        now
    )
    .fetch_all(conn)
    .await
}

/// How many proposals [`live_proposals`] would return.
pub(super) async fn count_live_proposals(
    conn: &mut PgConnection,
    xid: &[u8; 32],
    parent: Option<&[u8]>,
    now: i64,
) -> sqlx::Result<i64> {
    sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM group_registrar_proposals
           WHERE xid = $1 AND parent IS NOT DISTINCT FROM $2 AND (exp IS NULL OR exp >= $3)"#,
        xid.as_slice(),
        parent,
        now
    )
    .fetch_one(conn)
    .await
}

/// The founding proposals held, over all groups. A settled founding
/// delivery deletes its proposal row, so every such row is unsettled.
pub(super) async fn count_founding(conn: &mut PgConnection) -> sqlx::Result<i64> {
    sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM group_registrar_proposals WHERE parent IS NULL"#
    )
    .fetch_one(conn)
    .await
}

pub(super) struct NewProposal<'a> {
    pub xid: &'a [u8; 32],
    pub entry_hash: &'a [u8; 32],
    pub seq: i64,
    pub parent: Option<&'a [u8; 32]>,
    pub op: &'a [u8],
    pub keys: &'a [u8],
    pub approved: bool,
    pub exp: Option<i64>,
    pub stored_at: i64,
}

pub(super) async fn insert_proposal(
    conn: &mut PgConnection,
    p: NewProposal<'_>,
) -> sqlx::Result<()> {
    sqlx::query!(
        "INSERT INTO group_registrar_proposals
             (xid, entry_hash, seq, parent, op, keys, approved, exp, stored_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        p.xid.as_slice(),
        p.entry_hash.as_slice(),
        p.seq,
        p.parent.map(|h| h.as_slice()),
        p.op,
        p.keys,
        p.approved,
        p.exp,
        p.stored_at
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Replace a held proposal's signed entry and keys after a merge. `stored_at`
/// is not touched: it is when the proposal was first stored.
pub(super) async fn update_proposal(
    conn: &mut PgConnection,
    xid: &[u8; 32],
    entry_hash: &[u8; 32],
    op: &[u8],
    keys: &[u8],
    approved: bool,
) -> sqlx::Result<()> {
    sqlx::query!(
        "UPDATE group_registrar_proposals SET op = $3, keys = $4, approved = $5
         WHERE xid = $1 AND entry_hash = $2",
        xid.as_slice(),
        entry_hash.as_slice(),
        op,
        keys,
        approved
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Delete the XID's founding proposal. Returns how many rows went.
pub(super) async fn delete_founding(conn: &mut PgConnection, xid: &[u8; 32]) -> sqlx::Result<u64> {
    let done = sqlx::query!(
        "DELETE FROM group_registrar_proposals WHERE xid = $1 AND parent IS NULL",
        xid.as_slice()
    )
    .execute(conn)
    .await?;
    Ok(done.rows_affected())
}

/// When the XID's founding proposal was first stored, if one is held.
pub(super) async fn founding_stored_at(
    conn: &mut PgConnection,
    xid: &[u8; 32],
) -> sqlx::Result<Option<i64>> {
    sqlx::query_scalar!(
        "SELECT stored_at FROM group_registrar_proposals WHERE xid = $1 AND parent IS NULL",
        xid.as_slice()
    )
    .fetch_optional(conn)
    .await
}

/// The XIDs of founding proposals first stored at or before `cutoff`,
/// oldest first. A candidate list, and nothing more.
pub(super) async fn founding_candidates(
    conn: &mut PgConnection,
    cutoff: i64,
) -> sqlx::Result<Vec<Vec<u8>>> {
    sqlx::query_scalar!(
        "SELECT xid FROM group_registrar_proposals
         WHERE parent IS NULL AND stored_at <= $1 ORDER BY stored_at, xid",
        cutoff
    )
    .fetch_all(conn)
    .await
}
