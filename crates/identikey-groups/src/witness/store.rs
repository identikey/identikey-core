//! The witness's rows (migration `0012_group_witness.sql`), its advisory
//! locks, and the key's row lock.
//!
//! Every function takes the connection of the caller's transaction. A
//! request that settles, delivers, signs a head, or admits takes the
//! group's turn first and reads the group only afterwards.

use sqlx::PgConnection;

/// Advisory-lock class of a group's turn at the witness. Not the
/// registrar's classes, so the two roles never wait on each other.
pub const GROUP_LOCK_CLASS: i32 = 0x4947_5701; // "IGW", 1
/// Advisory-lock class of the founding count's turn.
pub const FOUNDING_LOCK_CLASS: i32 = 0x4947_5702; // "IGW", 2

/// The id of a group's turn: the first four bytes of its XID. Two groups
/// whose ids collide wait for each other and nothing else.
pub fn group_lock_id(xid: &[u8; 32]) -> i32 {
    let [a, b, c, d, ..] = *xid;
    i32::from_be_bytes([a, b, c, d])
}

/// A `u64` as the 8 big-endian bytes a `time` or an event's `seq` column
/// holds.
pub(super) fn be(n: u64) -> Vec<u8> {
    n.to_be_bytes().to_vec()
}

fn from_be(bytes: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(bytes.try_into().ok()?))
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

/// Take the founding count's turn. Only ever taken after the caller's own
/// group's turn.
pub(super) async fn lock_founding(conn: &mut PgConnection) -> sqlx::Result<()> {
    sqlx::query!("SELECT pg_advisory_xact_lock($1, 0)", FOUNDING_LOCK_CLASS)
        .fetch_one(conn)
        .await?;
    Ok(())
}

/// The commit of this transaction returns only after its write-ahead log is
/// flushed, whatever the database or role default is.
pub(super) async fn durable_commit(conn: &mut PgConnection) -> sqlx::Result<()> {
    sqlx::query!("SET LOCAL synchronous_commit = on")
        .execute(conn)
        .await?;
    Ok(())
}

/// One database setting, as `SHOW` prints it.
pub(super) async fn setting(conn: &mut PgConnection, name: &str) -> sqlx::Result<String> {
    let value = sqlx::query_scalar!(r#"SELECT current_setting($1) AS "value!""#, name)
        .fetch_one(conn)
        .await?;
    Ok(value)
}

// ---------------------------------------------------------------------------
// Groups and rows
// ---------------------------------------------------------------------------

/// A row of `group_witness_rows`.
#[derive(Clone, Debug)]
pub(super) struct Row {
    pub seq: u64,
    pub entry_hash: [u8; 32],
    pub time: u64,
    pub signer: Vec<u8>,
    pub exit: bool,
    pub own: bool,
    pub receipt: Option<[u8; 64]>,
    pub op: Vec<u8>,
    pub keys: Vec<u8>,
}

struct Stored {
    seq: i64,
    entry_hash: Vec<u8>,
    time: Vec<u8>,
    signer: Vec<u8>,
    label: String,
    own: bool,
    receipt: Option<Vec<u8>>,
    op: Vec<u8>,
    keys: Vec<u8>,
}

impl Stored {
    /// `None` only for a row this witness did not write: the schema's
    /// checks give every other row these shapes.
    fn row(self) -> Option<Row> {
        Some(Row {
            seq: u64::try_from(self.seq).ok()?,
            entry_hash: self.entry_hash.as_slice().try_into().ok()?,
            time: from_be(&self.time)?,
            signer: self.signer,
            exit: self.label == "exit",
            own: self.own,
            receipt: match self.receipt {
                None => None,
                Some(r) => Some(r.as_slice().try_into().ok()?),
            },
            op: self.op,
            keys: self.keys,
        })
    }
}

fn rows_of(stored: Vec<Stored>) -> sqlx::Result<Vec<Row>> {
    stored
        .into_iter()
        .map(|s| {
            s.row()
                .ok_or_else(|| sqlx::Error::Protocol("group witness: malformed row".into()))
        })
        .collect()
}

/// The stored record of a group the witness serves, or `None` when it does
/// not serve the group.
pub(super) async fn record(
    conn: &mut PgConnection,
    xid: &[u8; 32],
) -> sqlx::Result<Option<Vec<u8>>> {
    sqlx::query_scalar!(
        "SELECT record FROM group_witness_groups WHERE xid = $1",
        xid.as_slice()
    )
    .fetch_optional(conn)
    .await
}

/// Every row of a group, from sequence 0: its chain.
pub(super) async fn rows(conn: &mut PgConnection, xid: &[u8; 32]) -> sqlx::Result<Vec<Row>> {
    let stored = sqlx::query_as!(
        Stored,
        "SELECT seq, entry_hash, time, signer, label, own, receipt, op, keys
         FROM group_witness_rows WHERE xid = $1 ORDER BY seq",
        xid.as_slice()
    )
    .fetch_all(conn)
    .await?;
    rows_of(stored)
}

/// The row at a sequence.
pub(super) async fn row_at(
    conn: &mut PgConnection,
    xid: &[u8; 32],
    seq: u64,
) -> sqlx::Result<Option<Row>> {
    let Ok(seq) = i64::try_from(seq) else {
        return Ok(None);
    };
    let stored = sqlx::query_as!(
        Stored,
        "SELECT seq, entry_hash, time, signer, label, own, receipt, op, keys
         FROM group_witness_rows WHERE xid = $1 AND seq = $2",
        xid.as_slice(),
        seq
    )
    .fetch_optional(conn)
    .await?;
    Ok(rows_of(stored.into_iter().collect())?.pop())
}

/// The sequence of the row with this entry hash, if the group has one.
pub(super) async fn seq_of(
    conn: &mut PgConnection,
    xid: &[u8; 32],
    entry_hash: &[u8; 32],
) -> sqlx::Result<Option<u64>> {
    let seq = sqlx::query_scalar!(
        "SELECT seq FROM group_witness_rows WHERE xid = $1 AND entry_hash = $2",
        xid.as_slice(),
        entry_hash.as_slice()
    )
    .fetch_optional(conn)
    .await?;
    Ok(seq.and_then(|s| u64::try_from(s).ok()))
}

/// Whether the register explains a receipt under the witness's key: a row
/// for that group at that sequence with that entry hash, that key as the
/// key that settled it, and that time (profile 6.4 rule 11).
pub(super) async fn explains(
    conn: &mut PgConnection,
    xid: &[u8; 32],
    seq: u64,
    entry_hash: &[u8; 32],
    key: &[u8],
    time: u64,
) -> sqlx::Result<bool> {
    let Ok(seq) = i64::try_from(seq) else {
        return Ok(false);
    };
    let found = sqlx::query_scalar!(
        r#"SELECT EXISTS (
               SELECT 1 FROM group_witness_rows
               WHERE xid = $1 AND seq = $2 AND entry_hash = $3
                 AND signer = $4 AND time = $5 AND label = 'witness'
           ) AS "found!""#,
        xid.as_slice(),
        seq,
        entry_hash.as_slice(),
        key,
        be(time)
    )
    .fetch_one(conn)
    .await?;
    Ok(found)
}

/// The tip: the row at the highest sequence, as `(seq, entry hash)`.
pub(super) async fn tip(
    conn: &mut PgConnection,
    xid: &[u8; 32],
) -> sqlx::Result<Option<(u64, [u8; 32])>> {
    let row = sqlx::query!(
        "SELECT seq, entry_hash FROM group_witness_rows
         WHERE xid = $1 ORDER BY seq DESC LIMIT 1",
        xid.as_slice()
    )
    .fetch_optional(conn)
    .await?;
    Ok(row.and_then(|r| {
        Some((
            u64::try_from(r.seq).ok()?,
            r.entry_hash.as_slice().try_into().ok()?,
        ))
    }))
}

/// How many groups the witness serves.
pub(super) async fn count_groups(conn: &mut PgConnection) -> sqlx::Result<i64> {
    sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM group_witness_groups"#)
        .fetch_one(conn)
        .await
}

pub(super) async fn insert_group(
    conn: &mut PgConnection,
    xid: &[u8; 32],
    record: &[u8],
    origin: &str,
) -> sqlx::Result<()> {
    sqlx::query!(
        "INSERT INTO group_witness_groups (xid, record, origin) VALUES ($1, $2, $3)",
        xid.as_slice(),
        record,
        origin
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Replace the record, only if it is still the bytes that were read.
pub(super) async fn swap_record(
    conn: &mut PgConnection,
    xid: &[u8; 32],
    old: &[u8],
    new: &[u8],
) -> sqlx::Result<bool> {
    let done = sqlx::query!(
        "UPDATE group_witness_groups SET record = $3 WHERE xid = $1 AND record = $2",
        xid.as_slice(),
        old,
        new
    )
    .execute(conn)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// A row to write.
pub(super) struct NewRow<'a> {
    pub xid: &'a [u8; 32],
    pub seq: u64,
    pub entry_hash: &'a [u8; 32],
    pub parent: Option<&'a [u8; 32]>,
    pub time: u64,
    pub signer: &'a [u8],
    pub exit: bool,
    pub own: bool,
    pub receipt: Option<&'a [u8; 64]>,
    pub op: &'a [u8],
    pub keys: &'a [u8],
}

pub(super) async fn insert_row(conn: &mut PgConnection, r: NewRow<'_>) -> sqlx::Result<()> {
    let seq = i64::try_from(r.seq)
        .map_err(|_| sqlx::Error::Protocol("group witness: sequence out of range".into()))?;
    sqlx::query!(
        "INSERT INTO group_witness_rows
             (xid, seq, entry_hash, prev_seq, parent, time, signer, label, own, receipt, op, keys)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        r.xid.as_slice(),
        seq,
        r.entry_hash.as_slice(),
        r.parent.map(|_| seq.saturating_sub(1)),
        r.parent.map(|p| p.as_slice()),
        be(r.time),
        r.signer,
        if r.exit { "exit" } else { "witness" },
        r.own,
        r.receipt.map(|s| s.as_slice()),
        r.op,
        r.keys
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Whether an insert met a row that is already there.
pub(super) fn met_a_row(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .is_some_and(|e| e.is_unique_violation())
}

// ---------------------------------------------------------------------------
// Keys and recovery
// ---------------------------------------------------------------------------

/// Whether the key is in recovery, by a plain read. `None` when the
/// register has no record of the key.
pub(super) async fn recovering(conn: &mut PgConnection, key: &[u8]) -> sqlx::Result<Option<bool>> {
    sqlx::query_scalar!(
        "SELECT recovering FROM group_witness_keys WHERE key = $1",
        key
    )
    .fetch_optional(conn)
    .await
}

/// The same, taking the key's turn with every other signer: the row is
/// locked `FOR SHARE` to the end of the transaction, so a recovery that
/// starts later waits for it, and one that committed earlier is seen.
pub(super) async fn recovering_shared(
    conn: &mut PgConnection,
    key: &[u8],
) -> sqlx::Result<Option<bool>> {
    sqlx::query_scalar!(
        "SELECT recovering FROM group_witness_keys WHERE key = $1 FOR SHARE",
        key
    )
    .fetch_optional(conn)
    .await
}

/// Record a key. `false` when the register already records it.
pub(super) async fn insert_key(
    conn: &mut PgConnection,
    key: &[u8],
    recovering: bool,
) -> sqlx::Result<bool> {
    let done = sqlx::query!(
        "INSERT INTO group_witness_keys (key, recovering) VALUES ($1, $2)
         ON CONFLICT (key) DO NOTHING",
        key,
        recovering
    )
    .execute(conn)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Set the key's recovery flag, unconditionally, taking the key's turn.
pub(super) async fn set_recovering(
    conn: &mut PgConnection,
    key: &[u8],
    recovering: bool,
) -> sqlx::Result<()> {
    sqlx::query!(
        "UPDATE group_witness_keys SET recovering = $2 WHERE key = $1",
        key,
        recovering
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// A row under the witness's own key whose signer is not this key.
pub(super) async fn own_rows_under_another_key(
    conn: &mut PgConnection,
    key: &[u8],
) -> sqlx::Result<bool> {
    sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM group_witness_rows WHERE own AND signer <> $1) AS "found!""#,
        key
    )
    .fetch_one(conn)
    .await
}

/// An unexplained receipt: what was verified under the key.
pub(super) struct Evidence<'a> {
    pub xid: &'a [u8; 32],
    pub seq: u64,
    pub entry_hash: &'a [u8; 32],
    pub time: u64,
    pub exit: bool,
    pub receipt: &'a [u8; 64],
}

/// Record the evidence that started a recovery. The same receipt shown
/// again raises `seen` on its one row.
pub(super) async fn insert_evidence(
    conn: &mut PgConnection,
    key: &[u8],
    e: Evidence<'_>,
) -> sqlx::Result<()> {
    sqlx::query!(
        "INSERT INTO group_witness_recovery_events
             (key, kind, cause, xid, seq, entry_hash, receipt_time, label, receipt)
         VALUES ($1, 'started', 'unexplained-receipt', $2, $3, $4, $5, $6, $7)
         ON CONFLICT (key, xid, seq, entry_hash, receipt_time, label)
             WHERE cause = 'unexplained-receipt'
         DO UPDATE SET seen = group_witness_recovery_events.seen + 1, at = now()",
        key,
        e.xid.as_slice(),
        be(e.seq),
        e.entry_hash.as_slice(),
        be(e.time),
        if e.exit { "exit" } else { "witness" },
        e.receipt.as_slice()
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Record a start or an end that is not an unexplained receipt.
pub(super) async fn insert_event(
    conn: &mut PgConnection,
    key: &[u8],
    kind: &str,
    cause: &str,
    note: Option<&str>,
) -> sqlx::Result<()> {
    sqlx::query!(
        "INSERT INTO group_witness_recovery_events (key, kind, cause, note)
         VALUES ($1, $2, $3, $4)",
        key,
        kind,
        cause,
        note
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// One recovery event, for `status`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub kind: String,
    pub cause: String,
    pub xid: Option<Vec<u8>>,
    pub seq: Option<u64>,
    pub note: Option<String>,
    pub seen: i64,
}

pub(super) async fn events(conn: &mut PgConnection, key: &[u8]) -> sqlx::Result<Vec<Event>> {
    let rows = sqlx::query!(
        "SELECT kind, cause, xid, seq, note, seen FROM group_witness_recovery_events
         WHERE key = $1 ORDER BY id",
        key
    )
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| Event {
            kind: r.kind,
            cause: r.cause,
            xid: r.xid,
            seq: r.seq.as_deref().and_then(from_be),
            note: r.note,
            seen: r.seen,
        })
        .collect())
}
