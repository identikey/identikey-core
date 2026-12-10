//! Durable native authority (add-native-authority-store).
//!
//! Persistence around `identikey_auth::native_state::NativeState`.
//! The store does not accept a record the verifier refused, and it
//! holds no user signing key.

use identikey_auth::native_state::{NativeState, RawSig};
use sha2::{Digest, Sha256};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, PgPool, Row};

const MAX_RECORD: usize = 65_536;
const MAX_SIGS: usize = 4;
const MAX_SIG_LEN: usize = 4_627;
const LOCK_TIMEOUT: &str = "1s";

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error(transparent)]
    Sql(#[from] sqlx::Error),
    #[error("the authority row is locked")]
    Busy,
    #[error("the stored register does not replay")]
    Corrupt,
    #[error("this idempotency key was used for different bytes")]
    IdempotencyKeyReuse,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Hosted,
    NativeV2,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Accepted,
    Duplicate,
    Superseded,
    Conflict,
    Retained,
    Unlinked,
    Rejected(String),
    Refused(String),
}

impl Outcome {
    fn as_stored(&self) -> String {
        match self {
            Self::Accepted => "accepted".into(),
            Self::Duplicate => "duplicate".into(),
            Self::Superseded => "superseded".into(),
            Self::Conflict => "conflict".into(),
            Self::Retained => "retained".into(),
            Self::Unlinked => "unlinked".into(),
            Self::Rejected(r) => format!("rejected:{r}"),
            Self::Refused(r) => format!("refused:{r}"),
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "accepted" => Self::Accepted,
            "duplicate" => Self::Duplicate,
            "superseded" => Self::Superseded,
            "conflict" => Self::Conflict,
            "retained" => Self::Retained,
            "unlinked" => Self::Unlinked,
            "pin-installed" => Self::Accepted,
            other => {
                if let Some(r) = other.strip_prefix("rejected:") {
                    Self::Rejected(r.to_string())
                } else if let Some(r) = other.strip_prefix("refused:") {
                    Self::Refused(r.to_string())
                } else {
                    Self::Rejected(other.to_string())
                }
            }
        }
    }

    /// The outcome as the history service writes it on the wire.
    pub fn wire(&self) -> String {
        self.as_stored()
    }

    fn changes_state(&self) -> bool {
        matches!(
            self,
            Self::Accepted | Self::Superseded | Self::Conflict | Self::Retained
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ingested {
    pub outcome: Outcome,
    pub head: Option<HeadStatus>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Operational {
    pub alg: String,
    pub key: Vec<u8>,
    pub privileges: Vec<String>,
    pub not_before: Option<u64>,
    pub not_after: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Authority {
    Unknown,
    NotNative,
    None {
        status: String,
        reason: String,
    },
    Active {
        xid: [u8; 32],
        state: [u8; 32],
        head_seq: u64,
        operational: Vec<Operational>,
    },
}

impl Authority {
    pub fn permits(&self, alg: &str, key: &[u8], privilege: &str, now: u64) -> bool {
        let Self::Active { operational, .. } = self else {
            return false;
        };
        operational.iter().any(|op| {
            op.alg == alg
                && op.key == key
                && op.privileges.iter().any(|p| p == privilege)
                && op.not_before.is_none_or(|t| t <= now)
                && op.not_after.is_none_or(|t| now < t)
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadStatus {
    pub status: String,
    pub head_seq: u64,
    pub head_digest: Option<[u8; 32]>,
    pub handoff_digest: Option<[u8; 32]>,
    pub fork_seq: Option<u64>,
    pub evidence_count: u64,
    pub pin: Option<(u64, [u8; 32])>,
}

#[derive(Clone, Debug)]
pub struct StoredRecord {
    pub seq: u64,
    pub digest: [u8; 32],
    pub unsigned: Vec<u8>,
    pub sigs: Vec<RawSig>,
}

#[derive(Clone, Debug)]
pub struct PublicHistory {
    pub xid: [u8; 32],
    pub status: String,
    pub head_seq: u64,
    pub head_digest: Option<[u8; 32]>,
    pub chain: Vec<StoredRecord>,
    pub handoff: Option<StoredRecord>,
    pub evidence: Vec<StoredRecord>,
    pub fork_seq: Option<u64>,
    pub pin: Option<(u64, [u8; 32])>,
    pub head_operational: Vec<Operational>,
}

#[derive(Clone, Debug)]
pub struct RunLimits {
    pub max_records: usize,
    pub max_bytes: usize,
}

impl Default for RunLimits {
    fn default() -> Self {
        Self {
            max_records: 256,
            max_bytes: 8 * 1024 * 1024,
        }
    }
}

#[derive(Clone)]
struct Prepared {
    xid: [u8; 32],
    seq: u64,
    unsigned: Vec<u8>,
    sigs: Vec<RawSig>,
    sigs_cbor: Vec<u8>,
    digest: [u8; 32],
}

pub struct NativeAuthority {
    pool: PgPool,
}

impl NativeAuthority {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// A hosted enrollment the approval tests can insert without naming
    /// the table from another crate.
    pub async fn enroll_hosted(&self, xid: &[u8; 32]) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO authority_enrollments (xid, mode) VALUES ($1, 'hosted')")
            .bind(xid.as_slice())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn authority_mode(&self, xid: &[u8; 32]) -> Result<Option<Mode>, StoreError> {
        let mode: Option<String> =
            sqlx::query_scalar("SELECT mode FROM authority_enrollments WHERE xid = $1")
                .bind(xid.as_slice())
                .fetch_optional(&self.pool)
                .await?;
        mode.map(|m| parse_mode(&m)).transpose()
    }

    pub async fn ingest_candidate(
        &self,
        unsigned: &[u8],
        sigs: &[RawSig],
        classical_sound: bool,
        idem_key: Option<&[u8]>,
    ) -> Result<Ingested, StoreError> {
        let prepared = match prepare_one(unsigned, sigs) {
            Ok(p) => p,
            Err(outcome) => {
                return Ok(Ingested {
                    outcome,
                    head: None,
                });
            }
        };
        let xid = prepared.xid;
        self.apply(&xid, vec![prepared], classical_sound, idem_key, false)
            .await
    }

    pub async fn ingest_pinned_run(
        &self,
        xid: &[u8; 32],
        run: &[(&[u8], &[RawSig])],
        classical_sound: bool,
        idem_key: Option<&[u8]>,
        limits: &RunLimits,
    ) -> Result<Ingested, StoreError> {
        if run.is_empty() || run.len() > limits.max_records {
            return Ok(rejected("pin-missing"));
        }
        let mut bytes = 0usize;
        let mut prepared = Vec::new();
        for (unsigned, sigs) in run {
            bytes = bytes.saturating_add(unsigned.len());
            if bytes > limits.max_bytes {
                return Ok(refused("run-limit"));
            }
            let one = match prepare_one(unsigned, sigs) {
                Ok(p) => p,
                Err(outcome) => {
                    return Ok(Ingested {
                        outcome,
                        head: None,
                    });
                }
            };
            if one.xid != *xid {
                return Ok(rejected("xid-mismatch"));
            }
            prepared.push(one);
        }
        self.apply(xid, prepared, classical_sound, idem_key, true)
            .await
    }

    pub async fn install_pin(
        &self,
        xid: &[u8; 32],
        seq: u64,
        digest: &[u8; 32],
    ) -> Result<Ingested, StoreError> {
        if seq == 0 {
            return Ok(rejected("malformed"));
        }
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET LOCAL synchronous_commit = on")
            .execute(&mut *tx)
            .await?;
        sqlx::query("SELECT set_config('lock_timeout', $1, true)")
            .bind(LOCK_TIMEOUT)
            .execute(&mut *tx)
            .await?;
        let mode = ensure_native(&mut tx, xid).await?;
        if mode != Mode::NativeV2 {
            tx.rollback().await?;
            return Ok(refused("authority-mode-hosted"));
        }
        let head = lock_head(&mut tx, xid).await?;
        let mut state = replay(&mut tx, xid, &head).await?;
        let verdict = state.install_pin(seq, *digest);
        if verdict == "duplicate" {
            tx.rollback().await?;
            return Ok(Ingested {
                outcome: Outcome::Duplicate,
                head: Some(head),
            });
        }
        if verdict != "pin-installed" {
            tx.rollback().await?;
            return Ok(Ingested {
                outcome: Outcome::parse(&verdict),
                head: None,
            });
        }
        sqlx::query(
            "UPDATE native_authority_heads
             SET pin_seq = $2, pin_digest = $3, updated_at = now()
             WHERE xid = $1",
        )
        .bind(xid.as_slice())
        .bind(i64::try_from(seq).map_err(|_| StoreError::Corrupt)?)
        .bind(digest.as_slice())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        let head = self.status(xid).await?;
        Ok(Ingested {
            outcome: Outcome::Accepted,
            head,
        })
    }

    /// The borrow is a live `Transaction`, so this cannot run on an
    /// autocommit connection. The lock is held until that transaction ends.
    pub async fn authority_for_update(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        xid: &[u8; 32],
        _now: u64,
        classical_sound: bool,
    ) -> Result<Authority, StoreError> {
        load_authority(&mut *tx, xid, classical_sound, true).await
    }

    pub async fn authority_snapshot(
        &self,
        xid: &[u8; 32],
        _now: u64,
        classical_sound: bool,
    ) -> Result<Authority, StoreError> {
        let mut tx = self.pool.begin().await?;
        let authority = load_authority(&mut tx, xid, classical_sound, false).await?;
        tx.commit().await?;
        Ok(authority)
    }

    pub async fn public_history(
        &self,
        xid: &[u8; 32],
    ) -> Result<Option<PublicHistory>, StoreError> {
        let mode = self.authority_mode(xid).await?;
        if mode != Some(Mode::NativeV2) {
            return Ok(None);
        }
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await?;
        let Some(head) = read_head(&mut tx, xid).await? else {
            return Ok(None);
        };
        let rows = load_records(&mut tx, xid).await?;
        tx.commit().await?;
        let mut chain = Vec::new();
        let mut evidence = Vec::new();
        let mut handoff = None;
        for row in rows {
            match row.kind.as_str() {
                "chain" => chain.push(row.record),
                "evidence" => evidence.push(row.record),
                "handoff" => handoff = Some(row.record),
                _ => return Err(StoreError::Corrupt),
            }
        }
        chain.sort_by_key(|r| r.seq);
        let head_operational = match chain.last() {
            Some(rec) => decode_operational(&rec.unsigned)?,
            None => Vec::new(),
        };
        Ok(Some(PublicHistory {
            xid: *xid,
            status: head.status,
            head_seq: head.head_seq,
            head_digest: head.head_digest,
            chain,
            handoff,
            evidence,
            fork_seq: head.fork_seq,
            pin: head.pin,
            head_operational,
        }))
    }

    pub async fn status(&self, xid: &[u8; 32]) -> Result<Option<HeadStatus>, StoreError> {
        let mut conn = self.pool.acquire().await?;
        read_head(&mut conn, xid).await
    }

    pub async fn conflicts(&self, xid: &[u8; 32]) -> Result<Vec<StoredRecord>, StoreError> {
        let mut conn = self.pool.acquire().await?;
        let rows = load_records(&mut conn, xid).await?;
        Ok(rows
            .into_iter()
            .filter(|r| r.kind == "evidence")
            .map(|r| r.record)
            .collect())
    }
}

/// What `put_document` did with the bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DocumentPut {
    Stored,
    Held,
    /// No stored chain record at that sequence commits to these bytes.
    NotCommitted,
}

/// The kind, sequence, and digest of one stored record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordDigest {
    pub kind: String,
    pub seq: u64,
    pub digest: [u8; 32],
}

pub const MAX_DOCUMENT: usize = 8_192;

// Native history resolution (add-native-history-resolution). These read
// and write no authority: they never move a head and never gate anything.
impl NativeAuthority {
    /// Digests of every stored record of `xid`, in stored order. No
    /// record bytes are read and no lock is taken.
    pub async fn record_digests(&self, xid: &[u8; 32]) -> Result<Vec<RecordDigest>, StoreError> {
        let rows = sqlx::query(
            "SELECT kind, seq, digest FROM native_authority_records
             WHERE xid = $1 ORDER BY ordinal",
        )
        .bind(xid.as_slice())
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(RecordDigest {
                kind: row.try_get("kind")?,
                seq: u64::try_from(row.try_get::<i64, _>("seq")?)
                    .map_err(|_| StoreError::Corrupt)?,
                digest: bytes32(&row.try_get::<Vec<u8>, _>("digest")?)?,
            });
        }
        Ok(out)
    }

    /// The chain record at `seq`, if one is stored.
    pub async fn chain_record(
        &self,
        xid: &[u8; 32],
        seq: u64,
    ) -> Result<Option<StoredRecord>, StoreError> {
        let row = sqlx::query(
            "SELECT seq, digest, unsigned, sigs FROM native_authority_records
             WHERE xid = $1 AND seq = $2 AND kind = 'chain'",
        )
        .bind(xid.as_slice())
        .bind(i64::try_from(seq).map_err(|_| StoreError::Corrupt)?)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let sigs_cbor: Vec<u8> = row.try_get("sigs")?;
        Ok(Some(StoredRecord {
            seq,
            digest: bytes32(&row.try_get::<Vec<u8>, _>("digest")?)?,
            unsigned: row.try_get("unsigned")?,
            sigs: decode_sigs(&sigs_cbor).map_err(|_| StoreError::Corrupt)?,
        }))
    }

    /// Stores document bytes only when the stored chain record at `seq`
    /// commits to their SHA-256. The caller runs `document_projection`
    /// first. The store does not decode the document.
    pub async fn put_document(
        &self,
        xid: &[u8; 32],
        seq: u64,
        bytes: &[u8],
    ) -> Result<DocumentPut, StoreError> {
        if bytes.is_empty() || bytes.len() > MAX_DOCUMENT {
            return Ok(DocumentPut::NotCommitted);
        }
        let Some(record) = self.chain_record(xid, seq).await? else {
            return Ok(DocumentPut::NotCommitted);
        };
        let digest = sha256(bytes);
        if committed_document(&record.unsigned) != Some(digest) {
            return Ok(DocumentPut::NotCommitted);
        }
        let done = sqlx::query(
            "INSERT INTO native_history_documents (xid, digest, bytes) VALUES ($1, $2, $3)
             ON CONFLICT (xid, digest) DO NOTHING",
        )
        .bind(xid.as_slice())
        .bind(digest.as_slice())
        .bind(bytes)
        .execute(&self.pool)
        .await?;
        if done.rows_affected() == 1 {
            return Ok(DocumentPut::Stored);
        }
        match self.document(xid, &digest).await? {
            Some(held) if held == bytes => Ok(DocumentPut::Held),
            _ => Err(StoreError::Corrupt),
        }
    }

    pub async fn document(
        &self,
        xid: &[u8; 32],
        digest: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(sqlx::query_scalar(
            "SELECT bytes FROM native_history_documents WHERE xid = $1 AND digest = $2",
        )
        .bind(xid.as_slice())
        .bind(digest.as_slice())
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Records that the XID's own document named this host under `base`
    /// (the compared form). Never undone. The marker belongs to that base:
    /// a host started under another base does not read it.
    pub async fn declare(&self, xid: &[u8; 32], base: &str) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO native_history_served (xid, base) VALUES ($1, $2)
             ON CONFLICT (xid, base) DO NOTHING",
        )
        .bind(xid.as_slice())
        .bind(base)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Every XID that named this host under `base`. Read once at boot.
    pub async fn declared(&self, base: &str) -> Result<Vec<[u8; 32]>, StoreError> {
        let rows: Vec<Vec<u8>> =
            sqlx::query_scalar("SELECT xid FROM native_history_served WHERE base = $1")
                .bind(base)
                .fetch_all(&self.pool)
                .await?;
        rows.iter().map(|b| bytes32(b)).collect()
    }

    /// Appends a run of chain records in one transaction: every record is
    /// stored or none is. Each must be `accepted` on what the store holds
    /// and the records before it in the run. The first that is not stops
    /// the run, nothing is written (not the enrollment either), and its
    /// outcome is returned. A lock timeout, a failed insert, and a commit
    /// the database refuses leave nothing behind as well.
    ///
    /// One error does not say that: a connection lost while the database
    /// acknowledges the commit. The caller gets an error and cannot know
    /// whether the run was stored. Nothing fallible runs after the
    /// commit, so that is the only case in which an `Err` from this
    /// function may stand beside stored records.
    ///
    /// This is for a caller that must not leave the store at a head in
    /// the middle of what it was given (issuer-sync). It costs one replay
    /// of the stored records and one verification of each new record,
    /// with the head row locked throughout.
    pub async fn ingest_chain_run(
        &self,
        xid: &[u8; 32],
        run: &[(&[u8], &[RawSig])],
        classical_sound: bool,
    ) -> Result<Ingested, StoreError> {
        let mut prepared = Vec::new();
        for (unsigned, sigs) in run {
            let one = match prepare_one(unsigned, sigs) {
                Ok(p) => p,
                Err(outcome) => {
                    return Ok(Ingested {
                        outcome,
                        head: None,
                    });
                }
            };
            if one.xid != *xid {
                return Ok(rejected("xid-mismatch"));
            }
            prepared.push(one);
        }
        if prepared.is_empty() {
            return Ok(rejected("malformed"));
        }
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET LOCAL synchronous_commit = on")
            .execute(&mut *tx)
            .await?;
        sqlx::query("SELECT set_config('lock_timeout', $1, true)")
            .bind(LOCK_TIMEOUT)
            .execute(&mut *tx)
            .await?;
        let mode = ensure_native(&mut tx, xid).await?;
        if mode != Mode::NativeV2 {
            tx.rollback().await?;
            return Ok(refused("authority-mode-hosted"));
        }
        let head = match lock_head(&mut tx, xid).await {
            Ok(h) => h,
            Err(StoreError::Sql(err)) => return Err(map_busy(err)),
            Err(err) => return Err(err),
        };
        let mut state = replay(&mut tx, xid, &head).await?;
        for one in &prepared {
            let outcome = Outcome::parse(&state.observe(&one.unsigned, &one.sigs, classical_sound));
            if !matches!(outcome, Outcome::Accepted) {
                tx.rollback().await?;
                return Ok(Ingested {
                    outcome,
                    head: None,
                });
            }
        }
        for one in &prepared {
            insert_record(&mut tx, one, Kind::Chain).await?;
        }
        write_head(&mut tx, xid, &state).await?;
        // The head is read inside the transaction. After the commit
        // nothing runs that can fail, so a committed run is never
        // reported as an error. (A commit whose acknowledgement is lost
        // with the connection is the one case no caller can decide.)
        let head = read_head(&mut tx, xid).await?;
        tx.commit().await.map_err(map_busy)?;
        Ok(Ingested {
            outcome: Outcome::Accepted,
            head,
        })
    }

    /// How many native XIDs this database holds. Names no XID.
    pub async fn native_count(&self) -> Result<u64, StoreError> {
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM authority_enrollments WHERE mode = 'native-v2'",
        )
        .fetch_one(&self.pool)
        .await?;
        u64::try_from(n).map_err(|_| StoreError::Corrupt)
    }
}

/// The `document` digest a record commits to, if it has one.
pub fn committed_document(unsigned: &[u8]) -> Option<[u8; 32]> {
    let Value::Map(map) = Value::from_bytes(unsigned).ok()? else {
        return None;
    };
    let (_, Value::Bytes(raw)) = map.iter().find(|(k, _)| k == "document")? else {
        return None;
    };
    <[u8; 32]>::try_from(raw.as_slice()).ok()
}

fn refused(reason: &str) -> Ingested {
    Ingested {
        outcome: Outcome::Refused(reason.into()),
        head: None,
    }
}

fn rejected(reason: &str) -> Ingested {
    Ingested {
        outcome: Outcome::Rejected(reason.into()),
        head: None,
    }
}

fn map_busy(err: sqlx::Error) -> StoreError {
    match &err {
        sqlx::Error::Database(db) if db.code().as_deref() == Some("55P03") => StoreError::Busy,
        _ => StoreError::Sql(err),
    }
}

fn parse_mode(mode: &str) -> Result<Mode, StoreError> {
    match mode {
        "hosted" => Ok(Mode::Hosted),
        "native-v2" => Ok(Mode::NativeV2),
        _ => Err(StoreError::Corrupt),
    }
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

struct RecordRow {
    kind: String,
    record: StoredRecord,
}

async fn read_mode(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    xid: &[u8; 32],
) -> Result<Option<Mode>, StoreError> {
    let mode: Option<String> =
        sqlx::query_scalar("SELECT mode FROM authority_enrollments WHERE xid = $1")
            .bind(xid.as_slice())
            .fetch_optional(&mut **tx)
            .await?;
    mode.map(|m| parse_mode(&m)).transpose()
}

async fn ensure_native(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    xid: &[u8; 32],
) -> Result<Mode, StoreError> {
    sqlx::query(
        "INSERT INTO authority_enrollments (xid, mode) VALUES ($1, 'native-v2')
         ON CONFLICT (xid) DO NOTHING",
    )
    .bind(xid.as_slice())
    .execute(&mut **tx)
    .await?;
    let mode = read_mode(tx, xid).await?.ok_or(StoreError::Corrupt)?;
    if mode == Mode::NativeV2 {
        sqlx::query(
            "INSERT INTO native_authority_heads
                (xid, status, head_seq, evidence_count)
             VALUES ($1, 'active', 0, 0)
             ON CONFLICT (xid) DO NOTHING",
        )
        .bind(xid.as_slice())
        .execute(&mut **tx)
        .await?;
    }
    Ok(mode)
}

async fn lock_head(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    xid: &[u8; 32],
) -> Result<HeadStatus, StoreError> {
    let row = sqlx::query(
        "SELECT status, head_seq, head_digest, handoff_digest, fork_seq, evidence_count,
                pin_seq, pin_digest
         FROM native_authority_heads WHERE xid = $1 FOR UPDATE",
    )
    .bind(xid.as_slice())
    .fetch_optional(&mut **tx)
    .await?;
    let row = row.ok_or(StoreError::Corrupt)?;
    head_from_row(&row)
}

async fn read_head(
    conn: &mut PgConnection,
    xid: &[u8; 32],
) -> Result<Option<HeadStatus>, StoreError> {
    let row = sqlx::query(
        "SELECT status, head_seq, head_digest, handoff_digest, fork_seq, evidence_count,
                pin_seq, pin_digest
         FROM native_authority_heads WHERE xid = $1",
    )
    .bind(xid.as_slice())
    .fetch_optional(&mut *conn)
    .await?;
    row.as_ref().map(head_from_row).transpose()
}

fn head_from_row(row: &PgRow) -> Result<HeadStatus, StoreError> {
    let head_seq =
        u64::try_from(row.try_get::<i64, _>("head_seq")?).map_err(|_| StoreError::Corrupt)?;
    let evidence_count =
        u64::try_from(row.try_get::<i32, _>("evidence_count")?).map_err(|_| StoreError::Corrupt)?;
    let pin_seq: Option<i64> = row.try_get("pin_seq")?;
    let pin_digest: Option<Vec<u8>> = row.try_get("pin_digest")?;
    let pin = match (pin_seq, pin_digest) {
        (Some(seq), Some(bytes)) => Some((
            u64::try_from(seq).map_err(|_| StoreError::Corrupt)?,
            bytes32(&bytes)?,
        )),
        (None, None) => None,
        _ => return Err(StoreError::Corrupt),
    };
    Ok(HeadStatus {
        status: row.try_get("status")?,
        head_seq,
        head_digest: opt_bytes32(row.try_get("head_digest")?)?,
        handoff_digest: opt_bytes32(row.try_get("handoff_digest")?)?,
        fork_seq: row
            .try_get::<Option<i64>, _>("fork_seq")?
            .map(|n| u64::try_from(n).map_err(|_| StoreError::Corrupt))
            .transpose()?,
        evidence_count,
        pin,
    })
}

fn bytes32(bytes: &[u8]) -> Result<[u8; 32], StoreError> {
    <[u8; 32]>::try_from(bytes).map_err(|_| StoreError::Corrupt)
}

fn opt_bytes32(bytes: Option<Vec<u8>>) -> Result<Option<[u8; 32]>, StoreError> {
    bytes.map(|b| bytes32(&b)).transpose()
}

async fn load_records(
    conn: &mut PgConnection,
    xid: &[u8; 32],
) -> Result<Vec<RecordRow>, StoreError> {
    let rows = sqlx::query(
        "SELECT kind, seq, digest, unsigned, sigs
         FROM native_authority_records WHERE xid = $1 ORDER BY ordinal",
    )
    .bind(xid.as_slice())
    .fetch_all(&mut *conn)
    .await?;
    let mut out = Vec::new();
    for row in rows {
        let seq = u64::try_from(row.try_get::<i64, _>("seq")?).map_err(|_| StoreError::Corrupt)?;
        let unsigned: Vec<u8> = row.try_get("unsigned")?;
        let sigs_cbor: Vec<u8> = row.try_get("sigs")?;
        out.push(RecordRow {
            kind: row.try_get("kind")?,
            record: StoredRecord {
                seq,
                digest: bytes32(&row.try_get::<Vec<u8>, _>("digest")?)?,
                unsigned,
                sigs: decode_sigs(&sigs_cbor).map_err(|_| StoreError::Corrupt)?,
            },
        });
    }
    Ok(out)
}

async fn replay(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    xid: &[u8; 32],
    head: &HeadStatus,
) -> Result<NativeState, StoreError> {
    let rows = load_records(tx, xid).await?;
    let mut chain: Vec<StoredRecord> = Vec::new();
    let mut evidence: Vec<StoredRecord> = Vec::new();
    let mut handoff = None;
    for row in rows {
        match row.kind.as_str() {
            "chain" => chain.push(row.record),
            "evidence" => evidence.push(row.record),
            "handoff" => handoff = Some(row.record),
            _ => return Err(StoreError::Corrupt),
        }
    }
    chain.sort_by_key(|r| r.seq);
    let mut state = match head.pin {
        Some((seq, digest)) => NativeState::with_pin(seq, digest),
        None => NativeState::new(),
    };
    if let Some((pin_seq, _)) = head.pin {
        if head.head_seq >= pin_seq {
            let take = usize::try_from(pin_seq).map_err(|_| StoreError::Corrupt)?;
            if chain.len() < take {
                return Err(StoreError::Corrupt);
            }
            let prefix: Vec<(&[u8], &[RawSig])> = chain
                .iter()
                .take(take)
                .map(|r| (r.unsigned.as_slice(), r.sigs.as_slice()))
                .collect();
            if state.observe_pinned_run(&prefix, true) != "accepted" {
                tracing::warn!(
                    xid = hex::encode(xid),
                    "native authority replay rejected a pin"
                );
                return Err(StoreError::Corrupt);
            }
            for rec in chain.iter().skip(take) {
                if state.observe(&rec.unsigned, &rec.sigs, true) != "accepted" {
                    return Err(StoreError::Corrupt);
                }
            }
        } else if !chain.is_empty() {
            return Err(StoreError::Corrupt);
        }
    } else {
        for rec in &chain {
            if state.observe(&rec.unsigned, &rec.sigs, true) != "accepted" {
                return Err(StoreError::Corrupt);
            }
        }
    }
    if let Some(rec) = &handoff {
        if state.observe(&rec.unsigned, &rec.sigs, true) != "superseded" {
            return Err(StoreError::Corrupt);
        }
    }
    for rec in &evidence {
        let verdict = state.observe(&rec.unsigned, &rec.sigs, true);
        if verdict != "conflict" && verdict != "retained" {
            return Err(StoreError::Corrupt);
        }
    }
    let summary = state.summary(true);
    let status = if summary.status == "empty" {
        "active"
    } else {
        summary.status.as_str()
    };
    if status != head.status || summary.head_seq != head.head_seq {
        return Err(StoreError::Corrupt);
    }
    if opt_hex(&summary.head_digest) != head.head_digest
        || opt_hex(&summary.handoff) != head.handoff_digest
        || summary.fork_seq != head.fork_seq
        || summary.evidence.len() as u64 != head.evidence_count
    {
        return Err(StoreError::Corrupt);
    }
    Ok(state)
}

fn opt_hex(value: &Option<String>) -> Option<[u8; 32]> {
    let text = value.as_ref()?;
    let bytes = hex::decode(text).ok()?;
    <[u8; 32]>::try_from(bytes).ok()
}

async fn insert_record(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    row: &Prepared,
    kind: Kind,
) -> Result<(), StoreError> {
    let kind = match kind {
        Kind::Chain => "chain",
        Kind::Handoff => "handoff",
        Kind::Evidence => "evidence",
    };
    sqlx::query(
        "INSERT INTO native_authority_records (xid, digest, kind, seq, unsigned, sigs)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(row.xid.as_slice())
    .bind(row.digest.as_slice())
    .bind(kind)
    .bind(i64::try_from(row.seq).map_err(|_| StoreError::Corrupt)?)
    .bind(&row.unsigned)
    .bind(&row.sigs_cbor)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn write_head(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    xid: &[u8; 32],
    state: &NativeState,
) -> Result<(), StoreError> {
    let sound = state.summary(true);
    let unsound = state.summary(false);
    let status = if sound.status == "empty" {
        "active"
    } else {
        sound.status.as_str()
    };
    let fork = match sound.fork_seq {
        Some(n) => Some(i64::try_from(n).map_err(|_| StoreError::Corrupt)?),
        None => None,
    };
    sqlx::query(
        "UPDATE native_authority_heads SET
            status = $2,
            head_seq = $3,
            head_digest = $4,
            handoff_digest = $5,
            fork_seq = $6,
            evidence_count = $7,
            authority_if_sound = $8,
            authority_if_unsound = $9,
            updated_at = now()
         WHERE xid = $1",
    )
    .bind(xid.as_slice())
    .bind(status)
    .bind(i64::try_from(sound.head_seq).map_err(|_| StoreError::Corrupt)?)
    .bind(opt_hex(&sound.head_digest).map(|d| d.to_vec()))
    .bind(opt_hex(&sound.handoff).map(|d| d.to_vec()))
    .bind(fork)
    .bind(i32::try_from(sound.evidence.len()).map_err(|_| StoreError::Corrupt)?)
    .bind(opt_hex(&sound.authority).map(|d| d.to_vec()))
    .bind(opt_hex(&unsound.authority).map(|d| d.to_vec()))
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn idempotency_hit(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    xid: &[u8; 32],
    key: &[u8],
    digest: &[u8; 32],
) -> Result<Option<Outcome>, StoreError> {
    if !(16..=64).contains(&key.len()) {
        return Err(StoreError::Corrupt);
    }
    let row: Option<(Vec<u8>, String)> = sqlx::query_as(
        "SELECT request_digest, outcome FROM native_authority_attempts
         WHERE xid = $1 AND idem_key = $2",
    )
    .bind(xid.as_slice())
    .bind(key)
    .fetch_optional(&mut **tx)
    .await?;
    let Some((stored, outcome)) = row else {
        return Ok(None);
    };
    if stored.as_slice() != digest {
        return Err(StoreError::IdempotencyKeyReuse);
    }
    Ok(Some(Outcome::parse(&outcome)))
}

// Per-test trace of the four `load_authority` steps. A process-wide
// counter races when tests run in parallel, so this stays on the thread
// that started the load.
#[cfg(test)]
thread_local! {
    static LOAD_TRACE: std::cell::RefCell<Vec<&'static str>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
fn load_step(name: &'static str) {
    LOAD_TRACE.with(|trace| trace.borrow_mut().push(name));
}

#[cfg(not(test))]
fn load_step(_name: &'static str) {}

/// A well-formed operational document used when no record row exists, so
/// the missing-record path does the same decode work as a present one.
fn absent_operational_bytes() -> Vec<u8> {
    use dcbor::prelude::*;
    let mut map = Map::new();
    map.insert("operational", Vec::<CBOR>::new());
    CBOR::from(map).to_cbor_data()
}

async fn load_authority(
    conn: &mut PgConnection,
    xid: &[u8; 32],
    classical_sound: bool,
    lock: bool,
) -> Result<Authority, StoreError> {
    // Every caller runs the enrollment read, the head read, the record
    // read, and one decode. The result is chosen after that work.
    load_step("enrollment");
    let mode: Option<String> =
        sqlx::query_scalar("SELECT mode FROM authority_enrollments WHERE xid = $1")
            .bind(xid.as_slice())
            .fetch_optional(&mut *conn)
            .await?;
    load_step("head");
    let sql = if lock {
        "SELECT status, head_seq, head_digest, authority_if_sound, authority_if_unsound, pin_seq
         FROM native_authority_heads WHERE xid = $1 FOR UPDATE"
    } else {
        "SELECT status, head_seq, head_digest, authority_if_sound, authority_if_unsound, pin_seq
         FROM native_authority_heads WHERE xid = $1"
    };
    let row = sqlx::query(sql)
        .bind(xid.as_slice())
        .fetch_optional(&mut *conn)
        .await
        .map_err(map_busy)?;
    // `head_digest` is null while the head is still at sequence 0.
    let digest: Vec<u8> = match &row {
        Some(row) => row
            .try_get::<Option<Vec<u8>>, _>("head_digest")?
            .unwrap_or_else(|| vec![0u8; 32]),
        None => vec![0u8; 32],
    };
    load_step("record");
    let unsigned: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT unsigned FROM native_authority_records WHERE xid = $1 AND digest = $2",
    )
    .bind(xid.as_slice())
    .bind(&digest)
    .fetch_optional(&mut *conn)
    .await?;
    load_step("decode");
    let decoded = match &unsigned {
        Some(bytes) => decode_operational(bytes)?,
        None => {
            let _ = decode_operational(&absent_operational_bytes())?;
            Vec::new()
        }
    };
    let Some(mode) = mode else {
        return Ok(Authority::Unknown);
    };
    if parse_mode(&mode)? != Mode::NativeV2 {
        return Ok(Authority::NotNative);
    }
    let Some(row) = row else {
        return Err(StoreError::Corrupt);
    };
    let status: String = row.try_get("status")?;
    let chosen: Option<Vec<u8>> = if classical_sound {
        row.try_get("authority_if_sound")?
    } else {
        row.try_get("authority_if_unsound")?
    };
    let Some(state) = chosen else {
        let pin_seq: Option<i64> = row.try_get("pin_seq")?;
        let head_seq: i64 = row.try_get("head_seq")?;
        let reason = if status != "active" {
            status.clone()
        } else if pin_seq.is_some_and(|pin| head_seq < pin) {
            "pin-pending".into()
        } else if !classical_sound {
            "classical-unsound".into()
        } else {
            status.clone()
        };
        return Ok(Authority::None { status, reason });
    };
    if unsigned.is_none() {
        return Err(StoreError::Corrupt);
    }
    Ok(Authority::Active {
        xid: *xid,
        state: bytes32(&state)?,
        head_seq: u64::try_from(row.try_get::<i64, _>("head_seq")?)
            .map_err(|_| StoreError::Corrupt)?,
        operational: decoded,
    })
}

fn decode_operational(unsigned: &[u8]) -> Result<Vec<Operational>, StoreError> {
    use dcbor::CBORCase;
    let cbor = dcbor::CBOR::try_from_data(unsigned).map_err(|_| StoreError::Corrupt)?;
    let CBORCase::Map(map) = cbor.into_case() else {
        return Err(StoreError::Corrupt);
    };
    let Some(ops) = map.get::<&str, dcbor::CBOR>("operational") else {
        return Err(StoreError::Corrupt);
    };
    let CBORCase::Array(items) = ops.into_case() else {
        return Err(StoreError::Corrupt);
    };
    let mut out = Vec::new();
    for item in items {
        let CBORCase::Map(entry) = item.into_case() else {
            return Err(StoreError::Corrupt);
        };
        out.push(read_op(&entry)?);
    }
    Ok(out)
}

fn read_op(entry: &dcbor::Map) -> Result<Operational, StoreError> {
    use dcbor::CBORCase;
    let alg = text_at(entry, "alg")?;
    let key = bytes_at(entry, "key")?;
    let privileges_cbor = entry
        .get::<&str, dcbor::CBOR>("privileges")
        .ok_or(StoreError::Corrupt)?;
    let CBORCase::Array(privs) = privileges_cbor.into_case() else {
        return Err(StoreError::Corrupt);
    };
    let mut privileges = Vec::new();
    for priv_ in privs {
        let CBORCase::Text(text) = priv_.into_case() else {
            return Err(StoreError::Corrupt);
        };
        privileges.push(text);
    }
    Ok(Operational {
        alg,
        key,
        privileges,
        not_before: opt_u64(entry, "not_before")?,
        not_after: opt_u64(entry, "not_after")?,
    })
}

fn text_at(map: &dcbor::Map, key: &str) -> Result<String, StoreError> {
    use dcbor::CBORCase;
    let value = map
        .get::<&str, dcbor::CBOR>(key)
        .ok_or(StoreError::Corrupt)?;
    match value.into_case() {
        CBORCase::Text(text) => Ok(text),
        _ => Err(StoreError::Corrupt),
    }
}

fn bytes_at(map: &dcbor::Map, key: &str) -> Result<Vec<u8>, StoreError> {
    use dcbor::CBORCase;
    let value = map
        .get::<&str, dcbor::CBOR>(key)
        .ok_or(StoreError::Corrupt)?;
    match value.into_case() {
        CBORCase::ByteString(bytes) => Ok(bytes.to_vec()),
        _ => Err(StoreError::Corrupt),
    }
}

fn opt_u64(map: &dcbor::Map, key: &str) -> Result<Option<u64>, StoreError> {
    use dcbor::CBORCase;
    let Some(value) = map.get::<&str, dcbor::CBOR>(key) else {
        return Ok(None);
    };
    match value.into_case() {
        CBORCase::Unsigned(n) => Ok(Some(n)),
        _ => Err(StoreError::Corrupt),
    }
}

fn prepare_one(unsigned: &[u8], sigs: &[RawSig]) -> Result<Prepared, Outcome> {
    if unsigned.is_empty() || unsigned.len() > MAX_RECORD || sigs.len() > MAX_SIGS {
        return Err(Outcome::Rejected("malformed".into()));
    }
    if sigs
        .iter()
        .any(|s| s.sig.len() > MAX_SIG_LEN || s.alg.is_empty())
    {
        return Err(Outcome::Rejected("malformed".into()));
    }
    let (xid, seq) = match read_xid_seq(unsigned) {
        Some(v) => v,
        None => return Err(Outcome::Rejected("malformed".into())),
    };
    let sigs_cbor = encode_sigs(sigs);
    let digest = sha256(unsigned);
    Ok(Prepared {
        xid,
        seq,
        unsigned: unsigned.to_vec(),
        sigs: sigs.to_vec(),
        sigs_cbor,
        digest,
    })
}

fn request_digest(kind: &str, prepared: &[Prepared]) -> [u8; 32] {
    let mut items = Vec::new();
    for row in prepared {
        let sigs = decode_sigs(&row.sigs_cbor).unwrap_or_default();
        let mut maps = Vec::new();
        for sig in sigs {
            maps.push(Value::Map(vec![
                ("alg".into(), Value::Text(sig.alg)),
                ("sig".into(), Value::Bytes(sig.sig)),
            ]));
        }
        items.push(Value::Array(vec![
            Value::Bytes(row.unsigned.clone()),
            Value::Array(maps),
        ]));
    }
    sha256(&Value::Array(vec![Value::Text(kind.into()), Value::Array(items)]).to_bytes())
}

fn encode_sigs(sigs: &[RawSig]) -> Vec<u8> {
    let maps = sigs
        .iter()
        .map(|sig| {
            Value::Map(vec![
                ("alg".into(), Value::Text(sig.alg.clone())),
                ("sig".into(), Value::Bytes(sig.sig.clone())),
            ])
        })
        .collect();
    Value::Array(maps).to_bytes()
}

fn decode_sigs(bytes: &[u8]) -> Result<Vec<RawSig>, ()> {
    let Value::Array(items) = Value::from_bytes(bytes)? else {
        return Err(());
    };
    let mut out = Vec::new();
    for item in items {
        let Value::Map(map) = item else {
            return Err(());
        };
        let alg = map
            .iter()
            .find(|(k, _)| k == "alg")
            .and_then(|(_, v)| match v {
                Value::Text(t) => Some(t.clone()),
                _ => None,
            })
            .ok_or(())?;
        let sig = map
            .iter()
            .find(|(k, _)| k == "sig")
            .and_then(|(_, v)| match v {
                Value::Bytes(b) => Some(b.clone()),
                _ => None,
            })
            .ok_or(())?;
        out.push(RawSig { alg, sig });
    }
    Ok(out)
}

fn read_xid_seq(bytes: &[u8]) -> Option<([u8; 32], u64)> {
    let Value::Map(map) = Value::from_bytes(bytes).ok()? else {
        return None;
    };
    let xid = map.iter().find(|(k, _)| k == "xid")?;
    let Value::Bytes(raw) = &xid.1 else {
        return None;
    };
    let xid = <[u8; 32]>::try_from(raw.as_slice()).ok()?;
    let seq = map.iter().find(|(k, _)| k == "seq")?;
    let Value::Uint(seq) = seq.1 else {
        return None;
    };
    Some((xid, seq))
}

#[derive(Clone)]
enum Value {
    Uint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    Map(Vec<(String, Value)>),
}

impl Value {
    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }

    fn from_bytes(data: &[u8]) -> Result<Self, ()> {
        let mut cur = Cursor { data, pos: 0 };
        let value = cur.read()?;
        if cur.pos == data.len() {
            Ok(value)
        } else {
            Err(())
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Uint(n) => encode_head(0, *n, out),
            Self::Bytes(b) => {
                encode_head(2, b.len() as u64, out);
                out.extend_from_slice(b);
            }
            Self::Text(s) => {
                encode_head(3, s.len() as u64, out);
                out.extend_from_slice(s.as_bytes());
            }
            Self::Array(items) => {
                encode_head(4, items.len() as u64, out);
                for item in items {
                    item.encode(out);
                }
            }
            Self::Map(entries) => {
                let mut encoded = Vec::new();
                for (key, value) in entries {
                    let mut kb = Vec::new();
                    encode_head(3, key.len() as u64, &mut kb);
                    kb.extend_from_slice(key.as_bytes());
                    encoded.push((kb, value));
                }
                encoded.sort_by(|a, b| a.0.cmp(&b.0));
                encode_head(5, encoded.len() as u64, out);
                for (key, value) in encoded {
                    out.extend_from_slice(&key);
                    value.encode(out);
                }
            }
        }
    }
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn read(&mut self) -> Result<Value, ()> {
        let (major, n) = self.head()?;
        match major {
            0 => Ok(Value::Uint(n)),
            2 => Ok(Value::Bytes(self.take(n)?.to_vec())),
            3 => {
                let bytes = self.take(n)?;
                let text = std::str::from_utf8(bytes).map_err(|_| ())?.to_string();
                Ok(Value::Text(text))
            }
            4 => {
                let mut items = Vec::new();
                for _ in 0..n {
                    items.push(self.read()?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                let mut map = Vec::new();
                for _ in 0..n {
                    let Value::Text(key) = self.read()? else {
                        return Err(());
                    };
                    map.push((key, self.read()?));
                }
                Ok(Value::Map(map))
            }
            _ => Err(()),
        }
    }

    fn head(&mut self) -> Result<(u8, u64), ()> {
        let byte = *self.data.get(self.pos).ok_or(())?;
        self.pos += 1;
        let major = byte >> 5;
        let more = byte & 0x1f;
        let n = if more < 24 {
            u64::from(more)
        } else if more == 24 {
            u64::from(*self.take(1)?.first().ok_or(())?)
        } else if more == 25 {
            let b = self.take(2)?;
            u64::from(u16::from_be_bytes([
                *b.first().ok_or(())?,
                *b.get(1).ok_or(())?,
            ]))
        } else if more == 26 {
            let b = self.take(4)?;
            u64::from(u32::from_be_bytes([
                *b.first().ok_or(())?,
                *b.get(1).ok_or(())?,
                *b.get(2).ok_or(())?,
                *b.get(3).ok_or(())?,
            ]))
        } else if more == 27 {
            let b = self.take(8)?;
            let mut arr = [0u8; 8];
            arr.copy_from_slice(b);
            u64::from_be_bytes(arr)
        } else {
            return Err(());
        };
        Ok((major, n))
    }

    fn take(&mut self, n: u64) -> Result<&'a [u8], ()> {
        let n = usize::try_from(n).map_err(|_| ())?;
        let end = self.pos.checked_add(n).ok_or(())?;
        let slice = self.data.get(self.pos..end).ok_or(())?;
        self.pos = end;
        Ok(slice)
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;
    use crate::privilege::c2_native;
    use crate::rung::CustodyRung;
    use crate::store::{KeysStore, StoreError as KeysError};
    use crate::xid::Xid;
    use bc_components::XIDProvider;
    use ed25519_dalek::Signer;
    use identikey_auth::native_state::{NATIVE_DOMAIN, xid_for_ed25519};
    use sqlx::PgPool;

    fn sign(secret: &[u8; 32], msg: &[u8]) -> Vec<u8> {
        ed25519_dalek::SigningKey::from_bytes(secret)
            .sign(msg)
            .to_bytes()
            .to_vec()
    }

    fn domain_payload(unsigned: &[u8]) -> Vec<u8> {
        Value::Array(vec![
            Value::Text(NATIVE_DOMAIN.into()),
            Value::Bytes(unsigned.to_vec()),
        ])
        .to_bytes()
    }

    fn op(key: Vec<u8>, not_before: Option<u64>) -> Value {
        let mut map = vec![
            ("alg".into(), Value::Text("ed25519".into())),
            ("key".into(), Value::Bytes(key)),
            (
                "privileges".into(),
                Value::Array(vec![Value::Text("auth".into())]),
            ),
        ];
        if let Some(t) = not_before {
            map.push(("not_before".into(), Value::Uint(t)));
        }
        Value::Map(map)
    }

    fn signed(
        secret: &[u8; 32],
        seq: u64,
        prev: Option<[u8; 32]>,
        ops: Vec<Value>,
    ) -> (Vec<u8>, Vec<RawSig>, [u8; 32]) {
        let pk = ed25519_dalek::SigningKey::from_bytes(secret)
            .verifying_key()
            .to_bytes();
        let xid = xid_for_ed25519(&pk);
        let mut fields = vec![
            ("v".into(), Value::Uint(2)),
            ("seq".into(), Value::Uint(seq)),
            ("xid".into(), Value::Bytes(xid.to_vec())),
            (
                "control".into(),
                Value::Map(vec![(
                    "classical".into(),
                    Value::Map(vec![
                        ("alg".into(), Value::Text("ed25519".into())),
                        ("key".into(), Value::Bytes(pk.to_vec())),
                    ]),
                )]),
            ),
            ("operational".into(), Value::Array(ops)),
        ];
        if let Some(prev) = prev {
            fields.push(("prev".into(), Value::Bytes(prev.to_vec())));
        }
        let unsigned = Value::Map(fields).to_bytes();
        let sig = sign(secret, &domain_payload(&unsigned));
        (
            unsigned,
            vec![RawSig {
                alg: "ed25519".into(),
                sig,
            }],
            xid,
        )
    }

    fn device() -> (Vec<u8>, [u8; 32]) {
        let secret = [9u8; 32];
        let pk = ed25519_dalek::SigningKey::from_bytes(&secret)
            .verifying_key()
            .to_bytes();
        (pk.to_vec(), secret)
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn load_authority_runs_the_same_steps_for_four_xids(pool: PgPool) {
        let store = NativeAuthority::new(pool.clone());
        let control = [1u8; 32];
        let (device_pk, _) = device();
        let (genesis, sigs, xid) = signed(&control, 1, None, vec![op(device_pk.clone(), None)]);
        store
            .ingest_candidate(&genesis, &sigs, true, None)
            .await
            .unwrap();
        let (next, next_sigs, _) = signed(&control, 2, Some(sha256(&genesis)), vec![op(device_pk, None)]);
        store
            .ingest_candidate(&next, &next_sigs, true, None)
            .await
            .unwrap();
        let hosted = [4u8; 32];
        store.enroll_hosted(&hosted).await.unwrap();
        let pending = [6u8; 32];
        store.install_pin(&pending, 1, &[7u8; 32]).await.unwrap();
        fn take_trace() -> Vec<&'static str> {
            super::LOAD_TRACE.with(|trace| std::mem::take(&mut *trace.borrow_mut()))
        }
        async fn steps(store: &NativeAuthority, xid: &[u8; 32]) -> Vec<&'static str> {
            take_trace();
            let _ = store.authority_snapshot(xid, 10, true).await;
            take_trace()
        }
        let unknown = steps(&store, &[8u8; 32]).await;
        let hosted_steps = steps(&store, &hosted).await;
        let matching = steps(&store, &xid).await;
        let pending_steps = steps(&store, &pending).await;
        assert_eq!(
            unknown,
            ["enrollment", "head", "record", "decode"],
            "enrollment, head, record, decode"
        );
        assert_eq!(hosted_steps, unknown);
        assert_eq!(matching, unknown);
        assert_eq!(pending_steps, unknown);
        assert!(matches!(
            store.authority_snapshot(&pending, 10, true).await.unwrap(),
            Authority::None { reason, .. } if reason == "pin-pending"
        ));
        assert!(matches!(
            store.authority_snapshot(&[8u8; 32], 10, true).await.unwrap(),
            Authority::Unknown
        ));
        assert!(matches!(
            store.authority_snapshot(&hosted, 10, true).await.unwrap(),
            Authority::NotNative
        ));
        assert!(matches!(
            store.authority_snapshot(&xid, 10, true).await.unwrap(),
            Authority::Active { .. }
        ));
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn restart_then_revocation_removes_auth(pool: PgPool) {
        let (device_pk, _) = device();
        let (genesis, genesis_sigs, xid) =
            signed(&[1u8; 32], 1, None, vec![op(device_pk.clone(), None)]);
        let store = NativeAuthority::new(pool.clone());
        let first = store
            .ingest_candidate(&genesis, &genesis_sigs, true, None)
            .await
            .unwrap();
        assert!(matches!(first.outcome, Outcome::Accepted));
        let again = NativeAuthority::new(pool);
        let snap = again.authority_snapshot(&xid, 10, true).await.unwrap();
        assert!(snap.permits("ed25519", &device_pk, "auth", 10));
        let prev = sha256(&genesis);
        let (next, next_sigs, _) = signed(&[1u8; 32], 2, Some(prev), vec![]);
        let revoked = again
            .ingest_candidate(&next, &next_sigs, true, None)
            .await
            .unwrap();
        assert!(matches!(revoked.outcome, Outcome::Accepted));
        let after = again.authority_snapshot(&xid, 10, true).await.unwrap();
        assert!(!after.permits("ed25519", &device_pk, "auth", 10));
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn idempotent_retry_and_key_reuse(pool: PgPool) {
        let (device_pk, _) = device();
        let (genesis, sigs, xid) = signed(&[2u8; 32], 1, None, vec![op(device_pk, None)]);
        let store = NativeAuthority::new(pool.clone());
        let key = [7u8; 16];
        let first = store
            .ingest_candidate(&genesis, &sigs, true, Some(&key))
            .await
            .unwrap();
        assert!(matches!(first.outcome, Outcome::Accepted));
        let head_before = store.status(&xid).await.unwrap();
        let records_before: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::bigint FROM native_authority_records WHERE xid = $1",
        )
        .bind(xid.as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
        let retry = store
            .ingest_candidate(&genesis, &sigs, true, Some(&key))
            .await
            .unwrap();
        assert!(matches!(retry.outcome, Outcome::Accepted));
        assert_eq!(store.status(&xid).await.unwrap(), head_before);
        let records_after: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::bigint FROM native_authority_records WHERE xid = $1",
        )
        .bind(xid.as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(records_before, records_after);
        let attempts: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::bigint FROM native_authority_attempts WHERE xid = $1 AND idem_key = $2",
        )
        .bind(xid.as_slice())
        .bind(key.as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(attempts, 1);
        let prev = sha256(&genesis);
        let (other, other_sigs, _) = signed(&[2u8; 32], 2, Some(prev), vec![]);
        let err = store
            .ingest_candidate(&other, &other_sigs, true, Some(&key))
            .await
            .unwrap_err();
        assert!(matches!(err, StoreError::IdempotencyKeyReuse));
        assert_eq!(store.status(&xid).await.unwrap(), head_before);
        let history = store.public_history(&xid).await.unwrap().unwrap();
        assert_eq!(history.chain.len(), 1);
        assert_eq!(records_before, 1);
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn concurrent_siblings_conflict_and_restart(pool: PgPool) {
        let (device_pk, _) = device();
        let (genesis, sigs, xid) = signed(&[4u8; 32], 1, None, vec![op(device_pk, None)]);
        let store = NativeAuthority::new(pool.clone());
        store
            .ingest_candidate(&genesis, &sigs, true, None)
            .await
            .unwrap();
        let prev = sha256(&genesis);
        let (a, a_sigs, _) = signed(&[4u8; 32], 2, Some(prev), vec![op(device().0, Some(1))]);
        let (b, b_sigs, _) = signed(&[4u8; 32], 2, Some(prev), vec![op(device().0, Some(2))]);
        let left = store.ingest_candidate(&a, &a_sigs, true, None);
        let right = store.ingest_candidate(&b, &b_sigs, true, None);
        let (l, r) = tokio::join!(left, right);
        let l = l.unwrap().outcome;
        let r = r.unwrap().outcome;
        assert!(matches!(
            l,
            Outcome::Accepted | Outcome::Conflict | Outcome::Retained
        ));
        assert!(matches!(
            r,
            Outcome::Accepted | Outcome::Conflict | Outcome::Retained
        ));
        for (mark, a_first) in [(1u8, true), (2u8, false)] {
            let secret = [180 + mark; 32];
            let (genesis, sigs, ordered) = signed(&secret, 1, None, vec![]);
            store
                .ingest_candidate(&genesis, &sigs, true, None)
                .await
                .unwrap();
            let prev = sha256(&genesis);
            let (left_rec, left_sigs, _) =
                signed(&secret, 2, Some(prev), vec![op(device().0, Some(1))]);
            let (right_rec, right_sigs, _) =
                signed(&secret, 2, Some(prev), vec![op(device().0, Some(2))]);
            let (first_rec, first_sigs, second_rec, second_sigs) = if a_first {
                (&left_rec, &left_sigs, &right_rec, &right_sigs)
            } else {
                (&right_rec, &right_sigs, &left_rec, &left_sigs)
            };
            store
                .ingest_candidate(first_rec, first_sigs, true, None)
                .await
                .unwrap();
            let second = store
                .ingest_candidate(second_rec, second_sigs, true, None)
                .await
                .unwrap();
            assert!(matches!(
                second.outcome,
                Outcome::Conflict | Outcome::Retained
            ));
            let chain: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::bigint FROM native_authority_records \
                 WHERE xid = $1 AND kind = 'chain' AND seq = 2",
            )
            .bind(ordered.as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
            let evidence: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::bigint FROM native_authority_records \
                 WHERE xid = $1 AND kind = 'evidence'",
            )
            .bind(ordered.as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(chain, 1);
            assert_eq!(evidence, 1);
            let head = store.status(&ordered).await.unwrap().unwrap();
            assert_eq!(head.status, "conflict");
            assert!(matches!(
                store.authority_snapshot(&ordered, 1, true).await.unwrap(),
                Authority::None { .. }
            ));
        }
        let history = NativeAuthority::new(pool)
            .public_history(&xid)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(history.status, "conflict");
        assert_eq!(history.evidence.len(), 1);
        assert_eq!(history.fork_seq, Some(2));
        let snap = store.authority_snapshot(&xid, 10, true).await.unwrap();
        assert!(matches!(snap, Authority::None { .. }));
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn earlier_rival_after_thirty_two_is_kept(pool: PgPool) {
        let (device_pk, _) = device();
        let (genesis, sigs, xid) = signed(&[5u8; 32], 1, None, vec![op(device_pk.clone(), None)]);
        let store = NativeAuthority::new(pool.clone());
        store
            .ingest_candidate(&genesis, &sigs, true, None)
            .await
            .unwrap();
        let prev = sha256(&genesis);
        for n in 1..=33 {
            let (rec, rec_sigs, _) = signed(
                &[5u8; 32],
                2,
                Some(prev),
                vec![op(device_pk.clone(), Some(n))],
            );
            store
                .ingest_candidate(&rec, &rec_sigs, true, None)
                .await
                .unwrap();
        }
        let (early, early_sigs, _) = signed(&[5u8; 32], 1, None, vec![op(device_pk, Some(99))]);
        let got = store
            .ingest_candidate(&early, &early_sigs, true, None)
            .await
            .unwrap();
        assert!(matches!(got.outcome, Outcome::Conflict | Outcome::Retained));
        let history = NativeAuthority::new(pool)
            .public_history(&xid)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(history.fork_seq, Some(1));
        assert!(history.evidence.iter().any(|r| r.seq == 1));
        assert!(history.evidence.len() >= 33);
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn wrong_pin_writes_nothing(pool: PgPool) {
        let (device_pk, _) = device();
        let (genesis, sigs, xid) = signed(&[6u8; 32], 1, None, vec![op(device_pk.clone(), None)]);
        let store = NativeAuthority::new(pool);
        let pin = store.install_pin(&xid, 2, &[9u8; 32]).await.unwrap();
        assert!(matches!(pin.outcome, Outcome::Accepted));
        let prev = sha256(&genesis);
        let (next, next_sigs, _) = signed(&[6u8; 32], 2, Some(prev), vec![op(device_pk, None)]);
        let run: [(&[u8], &[RawSig]); 2] = [(&genesis, &sigs), (&next, &next_sigs)];
        let got = store
            .ingest_pinned_run(&xid, &run, true, None, &RunLimits::default())
            .await
            .unwrap();
        assert!(matches!(got.outcome, Outcome::Rejected(_)));
        let head = store.status(&xid).await.unwrap().unwrap();
        assert_eq!(head.head_seq, 0);
        assert!(
            store
                .public_history(&xid)
                .await
                .unwrap()
                .unwrap()
                .chain
                .is_empty()
        );
        let auth = store.authority_snapshot(&xid, 1, true).await.unwrap();
        assert!(matches!(auth, Authority::None { .. }));
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn authority_mode_collision_both_ways(pool: PgPool) {
        let (device_pk, _) = device();
        let (genesis, sigs, xid) = signed(&[8u8; 32], 1, None, vec![op(device_pk, None)]);
        sqlx::query("INSERT INTO accounts (xid) VALUES ($1)")
            .bind(xid.as_slice())
            .execute(&pool)
            .await
            .unwrap();
        let store = NativeAuthority::new(pool.clone());
        let refused = store
            .ingest_candidate(&genesis, &sigs, true, None)
            .await
            .unwrap();
        assert!(matches!(refused.outcome, Outcome::Refused(_)));
        assert!(store.public_history(&xid).await.unwrap().is_none());
        for sql in [
            "SELECT COUNT(*)::bigint FROM native_authority_heads WHERE xid = $1",
            "SELECT COUNT(*)::bigint FROM native_authority_records WHERE xid = $1",
            "SELECT COUNT(*)::bigint FROM native_authority_attempts WHERE xid = $1",
        ] {
            let n: i64 = sqlx::query_scalar(sql)
                .bind(xid.as_slice())
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(n, 0, "{sql}");
        }
        let account: Vec<u8> = sqlx::query_scalar("SELECT xid FROM accounts WHERE xid = $1")
            .bind(xid.as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(account, xid);

        let (g2, s2, xid2) = signed(&[10u8; 32], 1, None, vec![]);
        assert!(matches!(
            store
                .ingest_candidate(&g2, &s2, true, None)
                .await
                .unwrap()
                .outcome,
            Outcome::Accepted
        ));
        let err = sqlx::query("INSERT INTO accounts (xid) VALUES ($1)")
            .bind(xid2.as_slice())
            .execute(&pool)
            .await
            .unwrap_err();
        let sqlx::Error::Database(db) = err else {
            panic!("expected database error")
        };
        assert_eq!(db.code().as_deref(), Some("IKA01"));
        let other = [11u8; 32];
        sqlx::query("INSERT INTO accounts (xid) VALUES ($1)")
            .bind(other.as_slice())
            .execute(&pool)
            .await
            .unwrap();
        let renamed = sqlx::query("UPDATE accounts SET xid = $1 WHERE xid = $2")
            .bind(xid2.as_slice())
            .bind(other.as_slice())
            .execute(&pool)
            .await
            .unwrap_err();
        let sqlx::Error::Database(db) = renamed else {
            panic!("expected database error")
        };
        assert_eq!(db.code().as_deref(), Some("IKA01"));
        let original: i64 =
            sqlx::query_scalar("SELECT COUNT(*)::bigint FROM accounts WHERE xid = $1")
                .bind(other.as_slice())
                .fetch_one(&pool)
                .await
                .unwrap();
        let gained: i64 =
            sqlx::query_scalar("SELECT COUNT(*)::bigint FROM accounts WHERE xid = $1")
                .bind(xid2.as_slice())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(original, 1);
        assert_eq!(gained, 0);

        let user = bc_components::PrivateKeyBase::new();
        let ours = bc_components::PrivateKeyBase::new();
        let doc = c2_native(&user, &ours).unwrap();
        let hosted = Xid::from(doc.xid()).as_bytes().to_vec();
        sqlx::query("INSERT INTO authority_enrollments (xid, mode) VALUES ($1, 'native-v2')")
            .bind(&hosted)
            .execute(&pool)
            .await
            .unwrap();
        let keys = KeysStore::from_pool(pool.clone());
        let err = keys
            .create_managed(CustodyRung::C2, &doc, &[1u8; 16])
            .await
            .unwrap_err();
        assert!(matches!(err, KeysError::AuthorityModeCollision));

        let custody = sqlx::query(
            "INSERT INTO custody_records (xid, rung, xid_document) VALUES ($1, 'c0', $2)",
        )
        .bind(xid2.as_slice())
        .bind(xid2.as_slice())
        .execute(&pool)
        .await;
        assert!(custody.is_err(), "native xid accepts no custody row");
        let cred = sqlx::query(
            "INSERT INTO credentials (xid, kind, device_public_key) VALUES ($1, 'identikey_auth', $2)",
        )
        .bind(xid2.as_slice())
        .bind(xid2.as_slice())
        .execute(&pool)
        .await;
        assert!(cred.is_err(), "native xid accepts no credential");
    }

    fn op_window(
        key: Vec<u8>,
        privileges: &[&str],
        not_before: Option<u64>,
        not_after: Option<u64>,
    ) -> Value {
        let mut map = vec![
            ("alg".into(), Value::Text("ed25519".into())),
            ("key".into(), Value::Bytes(key)),
            (
                "privileges".into(),
                Value::Array(
                    privileges
                        .iter()
                        .map(|p| Value::Text((*p).into()))
                        .collect(),
                ),
            ),
        ];
        if let Some(t) = not_before {
            map.push(("not_before".into(), Value::Uint(t)));
        }
        if let Some(t) = not_after {
            map.push(("not_after".into(), Value::Uint(t)));
        }
        Value::Map(map)
    }

    fn handoff(
        secret: &[u8; 32],
        seq: u64,
        prev: [u8; 32],
        xid: [u8; 32],
    ) -> (Vec<u8>, Vec<RawSig>) {
        let unsigned = Value::Map(vec![
            ("prev".into(), Value::Bytes(prev.to_vec())),
            ("seq".into(), Value::Uint(seq)),
            ("v".into(), Value::Uint(3)),
            ("xid".into(), Value::Bytes(xid.to_vec())),
        ])
        .to_bytes();
        let msg = Value::Array(vec![
            Value::Text(identikey_auth::native_state::HANDOFF_DOMAIN.into()),
            Value::Bytes(unsigned.clone()),
        ])
        .to_bytes();
        (
            unsigned,
            vec![RawSig {
                alg: "ed25519".into(),
                sig: sign(secret, &msg),
            }],
        )
    }

    fn signed_next(
        secret: &[u8; 32],
        seq: u64,
        prev: Option<[u8; 32]>,
        next: [u8; 32],
        ops: Vec<Value>,
    ) -> (Vec<u8>, Vec<RawSig>, [u8; 32]) {
        let (mut unsigned, _sigs, xid) = signed(secret, seq, prev, ops);
        let parsed = Value::from_bytes(&unsigned).expect("record");
        let Value::Map(mut fields) = parsed else {
            panic!("map");
        };
        for (k, v) in &mut fields {
            if k == "control" {
                let Value::Map(mut control) = std::mem::replace(v, Value::Uint(0)) else {
                    panic!("control");
                };
                control.push(("next".into(), Value::Bytes(next.to_vec())));
                *v = Value::Map(control);
            }
        }
        unsigned = Value::Map(fields).to_bytes();
        let sig = sign(secret, &domain_payload(&unsigned));
        (
            unsigned,
            vec![RawSig {
                alg: "ed25519".into(),
                sig,
            }],
            xid,
        )
    }

    // A separate one-connection pool pins each ingest participant to a known
    // backend, so unrelated parallel sqlx tests cannot satisfy our wait oracle.
    async fn ingest_participant(pool: &PgPool) -> (NativeAuthority, i32) {
        let participant = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_with((*pool.connect_options()).clone())
            .await
            .unwrap();
        let pid = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&participant)
            .await
            .unwrap();
        (NativeAuthority::new(participant), pid)
    }

    async fn wait_for_blocker(pool: &PgPool, waiter: i32, blocker: i32) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid = $1 AND NOT granted)
                 AND $2 = ANY(pg_blocking_pids($1))",
            )
            .bind(waiter)
            .bind(blocker)
            .fetch_one(pool)
            .await
            .unwrap();
            if blocked {
                return;
            }
            if std::time::Instant::now() > deadline {
                panic!("backend {waiter} did not block on backend {blocker}");
            }
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn fresh_transaction_lock_both_orders(pool: PgPool) {
        let (device_pk, _) = device();
        let (genesis, genesis_sigs, xid) =
            signed(&[21u8; 32], 1, None, vec![op(device_pk.clone(), None)]);
        let store = NativeAuthority::new(pool.clone());
        store
            .ingest_candidate(&genesis, &genesis_sigs, true, None)
            .await
            .unwrap();

        let mut fresh = pool.begin().await.unwrap();
        let locked = NativeAuthority::authority_for_update(&mut fresh, &xid, 10, true)
            .await
            .unwrap();
        assert!(locked.permits("ed25519", &device_pk, "auth", 10));
        fresh.commit().await.unwrap();

        let prev = sha256(&genesis);
        let (drop, drop_sigs, _) = signed(&[21u8; 32], 2, Some(prev), vec![]);
        let mut hold = pool.begin().await.unwrap();
        let held = NativeAuthority::authority_for_update(&mut hold, &xid, 10, true)
            .await
            .unwrap();
        assert!(held.permits("ed25519", &device_pk, "auth", 10));
        let hold_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *hold)
            .await
            .unwrap();
        let (revoking, revoke_pid) = ingest_participant(&pool).await;
        let waiter = tokio::spawn(async move {
            revoking
                .ingest_candidate(&drop, &drop_sigs, true, None)
                .await
        });
        wait_for_blocker(&pool, revoke_pid, hold_pid).await;
        let seq: i64 =
            sqlx::query_scalar("SELECT head_seq FROM native_authority_heads WHERE xid = $1")
                .bind(xid.as_slice())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(seq, 1, "revocation has not committed under the lookup lock");
        hold.commit().await.unwrap();
        let revoked = waiter.await.unwrap().unwrap();
        assert!(matches!(revoked.outcome, Outcome::Accepted));
        let mut after = pool.begin().await.unwrap();
        let denied = NativeAuthority::authority_for_update(&mut after, &xid, 10, true)
            .await
            .unwrap();
        assert!(!denied.permits("ed25519", &device_pk, "auth", 10));
        assert!(matches!(denied, Authority::Active { head_seq: 2, .. }));
        after.commit().await.unwrap();
    }

    /// H5: the caller sets a transaction-local lock_timeout. The lookup lock
    /// orders against a head advance, and a waiter that times out is Busy.
    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn caller_lock_timeout_is_retryable_busy(pool: PgPool) {
        let (device_pk, _) = device();
        let (genesis, genesis_sigs, xid) =
            signed(&[31u8; 32], 1, None, vec![op(device_pk, None)]);
        let store = NativeAuthority::new(pool.clone());
        store
            .ingest_candidate(&genesis, &genesis_sigs, true, None)
            .await
            .unwrap();

        let (holder, hold_pid) = ingest_participant(&pool).await;
        let mut hold = holder.pool.begin().await.unwrap();
        NativeAuthority::authority_for_update(&mut hold, &xid, 10, true)
            .await
            .unwrap();

        let prev = sha256(&genesis);
        let (advance, advance_sigs, _) = signed(&[31u8; 32], 2, Some(prev), vec![]);
        let (advancer, advance_pid) = ingest_participant(&pool).await;
        let advancing = tokio::spawn(async move {
            advancer
                .ingest_candidate(&advance, &advance_sigs, true, None)
                .await
        });
        wait_for_blocker(&pool, advance_pid, hold_pid).await;

        let (waiter, _) = ingest_participant(&pool).await;
        let mut waiting = waiter.pool.begin().await.unwrap();
        sqlx::query("SELECT set_config('lock_timeout', '200ms', true)")
            .execute(&mut *waiting)
            .await
            .unwrap();
        let timed_out = NativeAuthority::authority_for_update(&mut waiting, &xid, 10, true).await;
        assert!(
            matches!(timed_out, Err(StoreError::Busy)),
            "caller lock_timeout must surface as Busy, got {timed_out:?}"
        );
        drop(waiting);

        let seq: i64 =
            sqlx::query_scalar("SELECT head_seq FROM native_authority_heads WHERE xid = $1")
                .bind(xid.as_slice())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(seq, 1, "the blocked advance has not committed");

        hold.commit().await.unwrap();
        let advanced = advancing.await.unwrap().unwrap();
        assert!(matches!(advanced.outcome, Outcome::Accepted));

        let mut retry = waiter.pool.begin().await.unwrap();
        sqlx::query("SELECT set_config('lock_timeout', '200ms', true)")
            .execute(&mut *retry)
            .await
            .unwrap();
        let again = NativeAuthority::authority_for_update(&mut retry, &xid, 10, true)
            .await
            .unwrap();
        assert!(matches!(again, Authority::Active { head_seq: 2, .. }));
        retry.commit().await.unwrap();
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn fresh_transaction_lock_privilege_narrows(pool: PgPool) {
        let store = NativeAuthority::new(pool.clone());
        let (priv_pk, _) = device();
        let (gp, gps, xidp) = signed(
            &[24u8; 32],
            1,
            None,
            vec![op_window(priv_pk.clone(), &["auth"], None, None)],
        );
        store.ingest_candidate(&gp, &gps, true, None).await.unwrap();
        let prevp = sha256(&gp);
        let (narrow, narrow_s, _) = signed(
            &[24u8; 32],
            2,
            Some(prevp),
            vec![op_window(priv_pk.clone(), &["sign"], None, None)],
        );
        let mut hold_priv = pool.begin().await.unwrap();
        let held_priv = NativeAuthority::authority_for_update(&mut hold_priv, &xidp, 10, true)
            .await
            .unwrap();
        assert!(held_priv.permits("ed25519", &priv_pk, "auth", 10));
        let hold_priv_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *hold_priv)
            .await
            .unwrap();
        let (narrowing, narrow_pid) = ingest_participant(&pool).await;
        let priv_waiter = tokio::spawn(async move {
            narrowing
                .ingest_candidate(&narrow, &narrow_s, true, None)
                .await
        });
        wait_for_blocker(&pool, narrow_pid, hold_priv_pid).await;
        let seq: i64 =
            sqlx::query_scalar("SELECT head_seq FROM native_authority_heads WHERE xid = $1")
                .bind(xidp.as_slice())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            seq, 1,
            "privilege removal has not committed under the lookup lock"
        );
        hold_priv.commit().await.unwrap();
        let narrowed = priv_waiter.await.unwrap().unwrap();
        assert!(matches!(narrowed.outcome, Outcome::Accepted));
        let mut after_priv = pool.begin().await.unwrap();
        let denied_priv = NativeAuthority::authority_for_update(&mut after_priv, &xidp, 10, true)
            .await
            .unwrap();
        assert!(!denied_priv.permits("ed25519", &priv_pk, "auth", 10));
        assert!(denied_priv.permits("ed25519", &priv_pk, "sign", 10));
        after_priv.commit().await.unwrap();

        let (keep_pk, _) = device();
        let (g2, g2s, xid2) = signed(
            &[22u8; 32],
            1,
            None,
            vec![op_window(keep_pk.clone(), &["auth"], None, None)],
        );
        store.ingest_candidate(&g2, &g2s, true, None).await.unwrap();
        let prev2 = sha256(&g2);
        let (no_auth, no_auth_sigs, _) = signed(
            &[22u8; 32],
            2,
            Some(prev2),
            vec![op_window(keep_pk.clone(), &["sign"], None, None)],
        );
        sqlx::query(
            "CREATE FUNCTION natest_hold_head() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
               PERFORM pg_advisory_lock(740740);
               PERFORM pg_advisory_unlock(740740);
               RETURN NEW;
             END $$",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "CREATE TRIGGER natest_hold_head BEFORE UPDATE ON native_authority_heads
             FOR EACH ROW EXECUTE FUNCTION natest_hold_head()",
        )
        .execute(&pool)
        .await
        .unwrap();
        let mut holder = pool.acquire().await.unwrap();
        sqlx::query("SELECT pg_advisory_lock(740740)")
            .execute(&mut *holder)
            .await
            .unwrap();
        let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *holder)
            .await
            .unwrap();
        let (writing_store, ingest_pid) = ingest_participant(&pool).await;
        let writing = tokio::spawn(async move {
            writing_store
                .ingest_candidate(&no_auth, &no_auth_sigs, true, None)
                .await
        });
        wait_for_blocker(&pool, ingest_pid, holder_pid).await;
        let mut look = pool.begin().await.unwrap();
        let lookup_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *look)
            .await
            .unwrap();
        let pending = tokio::spawn(async move {
            NativeAuthority::authority_for_update(&mut look, &xid2, 10, true).await
        });
        wait_for_blocker(&pool, lookup_pid, ingest_pid).await;
        sqlx::query("SELECT pg_advisory_unlock(740740)")
            .execute(&mut *holder)
            .await
            .unwrap();
        let wrote = writing.await.unwrap().unwrap();
        assert!(matches!(wrote.outcome, Outcome::Accepted));
        let seen = pending.await.unwrap().unwrap();
        assert!(matches!(seen, Authority::Active { head_seq: 2, .. }));
        assert!(
            !seen.permits("ed25519", &keep_pk, "auth", 10),
            "lookup that waited on ingest sees the new head"
        );

        let (exp_pk, _) = device();
        let (g3, g3s, xid3) = signed(
            &[23u8; 32],
            1,
            None,
            vec![op_window(exp_pk.clone(), &["auth"], None, Some(5))],
        );
        store.ingest_candidate(&g3, &g3s, true, None).await.unwrap();
        let mut window = pool.begin().await.unwrap();
        let open = NativeAuthority::authority_for_update(&mut window, &xid3, 4, true)
            .await
            .unwrap();
        assert!(open.permits("ed25519", &exp_pk, "auth", 4));
        assert!(!open.permits("ed25519", &exp_pk, "auth", 5));
        window.commit().await.unwrap();
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn restart_superseded_conflict_and_pending_pin(pool: PgPool) {
        let (device_pk, _) = device();
        let secret = [31u8; 32];
        let (g1, s1, xid) = signed(&secret, 1, None, vec![op(device_pk.clone(), None)]);
        let store = NativeAuthority::new(pool.clone());
        store.ingest_candidate(&g1, &s1, true, None).await.unwrap();
        let p1 = sha256(&g1);
        let (n2, n2s, _) = signed(&secret, 2, Some(p1), vec![op(device_pk.clone(), None)]);
        store.ingest_candidate(&n2, &n2s, true, None).await.unwrap();
        let p2 = sha256(&n2);
        let (n3, n3s, _) = signed(&secret, 3, Some(p2), vec![op(device_pk, None)]);
        store.ingest_candidate(&n3, &n3s, true, None).await.unwrap();
        let p3 = sha256(&n3);
        let (n4, n4s, _) = signed(&secret, 4, Some(p3), vec![]);
        let before = store.status(&xid).await.unwrap().unwrap();
        let auth_before = store.authority_snapshot(&xid, 1, true).await.unwrap();
        let restarted = NativeAuthority::new(pool.clone());
        assert_eq!(restarted.status(&xid).await.unwrap().unwrap(), before);
        assert_eq!(
            restarted.authority_snapshot(&xid, 1, true).await.unwrap(),
            auth_before
        );
        let next = restarted
            .ingest_candidate(&n4, &n4s, true, None)
            .await
            .unwrap();
        assert!(matches!(next.outcome, Outcome::Accepted));
        assert_eq!(restarted.status(&xid).await.unwrap().unwrap().head_seq, 4);

        let (g, gs, sx) = signed(&[32u8; 32], 1, None, vec![]);
        store.ingest_candidate(&g, &gs, true, None).await.unwrap();
        let (hand, hs) = handoff(&[32u8; 32], 2, sha256(&g), sx);
        let sup = store
            .ingest_candidate(&hand, &hs, true, None)
            .await
            .unwrap();
        assert!(matches!(sup.outcome, Outcome::Superseded));
        let saved = store.status(&sx).await.unwrap().unwrap();
        assert_eq!(saved.status, "superseded");
        assert!(saved.handoff_digest.is_some());
        assert!(saved.pin.is_none());
        let again = NativeAuthority::new(pool.clone());
        let head = again.status(&sx).await.unwrap().unwrap();
        assert_eq!(head, saved);
        let (later, laters, _) = signed(&[32u8; 32], 2, Some(sha256(&g)), vec![]);
        let rival = again
            .ingest_candidate(&later, &laters, true, None)
            .await
            .unwrap();
        assert!(matches!(
            rival.outcome,
            Outcome::Conflict | Outcome::Retained
        ));
        let head = again.status(&sx).await.unwrap().unwrap();
        assert_eq!(head.status, "conflict");
        assert!(head.handoff_digest.is_some());
        assert_eq!(head.fork_seq, Some(2));
        let history = again.public_history(&sx).await.unwrap().unwrap();
        assert!(history.handoff.is_some());
        assert!(history.evidence.iter().any(|r| r.unsigned == later));
        assert!(matches!(
            again.authority_snapshot(&sx, 1, true).await.unwrap(),
            Authority::None { .. }
        ));
        let replay = NativeAuthority::new(pool.clone());
        let combined = replay.public_history(&sx).await.unwrap().unwrap();
        let mut verifier = identikey_auth::native_state::NativeState::new();
        for rec in &combined.chain {
            assert_eq!(verifier.observe(&rec.unsigned, &rec.sigs, true), "accepted");
        }
        let hand_row = combined.handoff.as_ref().expect("handoff");
        assert_eq!(
            verifier.observe(&hand_row.unsigned, &hand_row.sigs, true),
            "superseded"
        );
        for rec in &combined.evidence {
            let outcome = verifier.observe(&rec.unsigned, &rec.sigs, true);
            assert!(outcome == "conflict" || outcome == "retained", "{outcome}");
        }
        let summary = verifier.summary(true);
        assert_eq!(summary.status, combined.status);
        let digest = combined.head_digest.expect("head");
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(summary.head_digest.as_deref(), Some(hex.as_str()));
        let (later2, later2s, _) = signed(
            &[32u8; 32],
            2,
            Some(sha256(&g)),
            vec![op(device().0, Some(9))],
        );
        let second = replay
            .ingest_candidate(&later2, &later2s, true, None)
            .await
            .unwrap();
        assert!(matches!(second.outcome, Outcome::Retained));
        let replayed = replay.status(&sx).await.unwrap().unwrap();
        assert_eq!(replayed.status, "conflict");
        assert!(replayed.handoff_digest.is_some());
        assert_eq!(replayed.fork_seq, Some(2));
        assert!(replayed.evidence_count >= 2);
        assert!(matches!(
            replay.authority_snapshot(&sx, 1, true).await.unwrap(),
            Authority::None { .. }
        ));
        let kept = replay.public_history(&sx).await.unwrap().unwrap();
        assert!(kept.handoff.is_some());
        assert!(kept.evidence.iter().any(|r| r.unsigned == later));
        assert!(kept.evidence.iter().any(|r| r.unsigned == later2));
        let back =
            sqlx::query("UPDATE native_authority_heads SET status = 'active' WHERE xid = $1")
                .bind(sx.as_slice())
                .execute(&pool)
                .await
                .unwrap_err();
        let sqlx::Error::Database(db) = back else {
            panic!("expected database error");
        };
        assert_eq!(db.code().as_deref(), Some("IKA02"));

        let (cg, cs, cx) = signed(&[33u8; 32], 1, None, vec![]);
        store.ingest_candidate(&cg, &cs, true, None).await.unwrap();
        let cp = sha256(&cg);
        let (a, a_sigs, _) = signed(&[33u8; 32], 2, Some(cp), vec![op(device().0, Some(1))]);
        let (b, b_sigs, _) = signed(&[33u8; 32], 2, Some(cp), vec![op(device().0, Some(2))]);
        store
            .ingest_candidate(&a, &a_sigs, true, None)
            .await
            .unwrap();
        let rival = store
            .ingest_candidate(&b, &b_sigs, true, None)
            .await
            .unwrap();
        assert!(matches!(
            rival.outcome,
            Outcome::Conflict | Outcome::Retained
        ));
        let (third, third_s, _) = signed(&[33u8; 32], 2, Some(cp), vec![op(device().0, Some(3))]);
        let kept = NativeAuthority::new(pool.clone())
            .ingest_candidate(&third, &third_s, true, None)
            .await
            .unwrap();
        assert!(matches!(kept.outcome, Outcome::Retained));
        let (advance, advance_s, _) = signed(&[33u8; 32], 3, Some(sha256(&a)), vec![]);
        let blocked = store
            .ingest_candidate(&advance, &advance_s, true, None)
            .await
            .unwrap();
        assert!(matches!(blocked.outcome, Outcome::Rejected(ref r) if r == "frozen"));
        let conflicted = NativeAuthority::new(pool.clone())
            .status(&cx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(conflicted.status, "conflict");
        assert_eq!(conflicted.evidence_count, 2);
        let before_hand = store.public_history(&cx).await.unwrap().unwrap();
        let (hand3, hand3s) = handoff(&[33u8; 32], 3, sha256(&a), cx);
        let frozen_hand = store
            .ingest_candidate(&hand3, &hand3s, true, None)
            .await
            .unwrap();
        assert!(matches!(
            frozen_hand.outcome,
            Outcome::Rejected(ref r) if r == "frozen"
        ));
        let after_hand = store.public_history(&cx).await.unwrap().unwrap();
        assert_eq!(after_hand.chain.len(), before_hand.chain.len());
        assert_eq!(after_hand.evidence.len(), before_hand.evidence.len());
        assert_eq!(after_hand.head_digest, before_hand.head_digest);
        assert!(after_hand.handoff.is_none());
        let still = NativeAuthority::new(pool.clone())
            .status(&cx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(still, conflicted);

        let px = [34u8; 32];
        let pin = store.install_pin(&px, 2, &[7u8; 32]).await.unwrap();
        assert!(matches!(pin.outcome, Outcome::Accepted));
        let saved_pin = store.status(&px).await.unwrap().unwrap();
        assert_eq!(saved_pin.pin, Some((2, [7u8; 32])));
        let pending = NativeAuthority::new(pool)
            .status(&px)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pending, saved_pin);
        let snap = store.authority_snapshot(&px, 1, true).await.unwrap();
        assert!(matches!(snap, Authority::None { reason, .. } if reason == "pin-pending"));
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn concurrent_genesis_record_and_enrollment(pool: PgPool) {
        let store = NativeAuthority::new(pool.clone());
        for n in 0..8u8 {
            let secret = [40 + n; 32];
            let (genesis, sigs, xid) = signed(&secret, 1, None, vec![op(device().0, None)]);
            store
                .ingest_candidate(&genesis, &sigs, true, None)
                .await
                .unwrap();
            let prev = sha256(&genesis);
            let (a, a_s, _) = signed(
                &secret,
                2,
                Some(prev),
                vec![op(device().0, Some(u64::from(n) + 1))],
            );
            let (b, b_s, _) = signed(
                &secret,
                2,
                Some(prev),
                vec![op(device().0, Some(u64::from(n) + 100))],
            );
            let (l, r) = tokio::join!(
                store.ingest_candidate(&a, &a_s, true, None),
                store.ingest_candidate(&b, &b_s, true, None)
            );
            l.unwrap();
            r.unwrap();
            let chain: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::bigint FROM native_authority_records \
                 WHERE xid = $1 AND kind = 'chain' AND seq = 2",
            )
            .bind(xid.as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
            let evidence: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::bigint FROM native_authority_records \
                 WHERE xid = $1 AND kind = 'evidence'",
            )
            .bind(xid.as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(chain, 1);
            assert_eq!(evidence, 1);
            let head = store.status(&xid).await.unwrap().unwrap();
            assert_eq!(head.status, "conflict");
            assert!(matches!(
                store.authority_snapshot(&xid, 1, true).await.unwrap(),
                Authority::None { .. }
            ));
        }

        for n in 0..8u8 {
            let secret = [60 + n; 32];
            let (a, a_s, xid) = signed(&secret, 1, None, vec![op(device().0, Some(1))]);
            let (b, b_s, _) = signed(&secret, 1, None, vec![op(device().0, Some(2))]);
            let (l, r) = tokio::join!(
                store.ingest_candidate(&a, &a_s, true, None),
                store.ingest_candidate(&b, &b_s, true, None)
            );
            l.unwrap();
            r.unwrap();
            let modes: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::bigint FROM authority_enrollments WHERE xid = $1",
            )
            .bind(xid.as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(modes, 1);
            assert_eq!(
                store.status(&xid).await.unwrap().unwrap().status,
                "conflict"
            );
        }

        for n in 0..8u8 {
            let secret = [80 + n; 32];
            let (genesis, sigs, xid) = signed(&secret, 1, None, vec![]);
            store
                .ingest_candidate(&genesis, &sigs, true, None)
                .await
                .unwrap();
            let prev = sha256(&genesis);
            let (next, next_s, _) = signed(&secret, 2, Some(prev), vec![]);
            let (l, r) = tokio::join!(
                store.ingest_candidate(&next, &next_s, true, None),
                store.ingest_candidate(&next, &next_s, true, None)
            );
            let mut outcomes = vec![l.unwrap().outcome, r.unwrap().outcome];
            outcomes.sort_by_key(|o| o.as_stored());
            assert!(matches!(outcomes[0], Outcome::Accepted));
            assert!(matches!(outcomes[1], Outcome::Duplicate));
            let rows: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::bigint FROM native_authority_records WHERE xid = $1 AND seq = 2",
            )
            .bind(xid.as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(rows, 1);
        }

        for n in 0..8u8 {
            let secret = [100 + n; 32];
            let (genesis, sigs, xid) = signed(&secret, 1, None, vec![]);
            let inserted = sqlx::query("INSERT INTO accounts (xid) VALUES ($1)")
                .bind(xid.as_slice())
                .execute(&pool);
            let (account, native) = tokio::join!(
                inserted,
                store.ingest_candidate(&genesis, &sigs, true, None)
            );
            let mode: String =
                sqlx::query_scalar("SELECT mode FROM authority_enrollments WHERE xid = $1")
                    .bind(xid.as_slice())
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            let natives: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::bigint FROM native_authority_records WHERE xid = $1",
            )
            .bind(xid.as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
            let accounts: i64 =
                sqlx::query_scalar("SELECT COUNT(*)::bigint FROM accounts WHERE xid = $1")
                    .bind(xid.as_slice())
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            let modes: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::bigint FROM authority_enrollments WHERE xid = $1",
            )
            .bind(xid.as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(modes, 1);
            let heads: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::bigint FROM native_authority_heads WHERE xid = $1",
            )
            .bind(xid.as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
            let attempts: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::bigint FROM native_authority_attempts WHERE xid = $1",
            )
            .bind(xid.as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
            match mode.as_str() {
                "hosted" => {
                    assert!(account.is_ok());
                    assert!(matches!(native.unwrap().outcome, Outcome::Refused(_)));
                    assert_eq!(natives, 0);
                    assert_eq!(accounts, 1);
                    assert_eq!(heads, 0);
                    assert_eq!(attempts, 0);
                }
                "native-v2" => {
                    assert!(account.is_err());
                    assert!(matches!(
                        native.unwrap().outcome,
                        Outcome::Accepted | Outcome::Conflict
                    ));
                    assert_eq!(natives, 1);
                    assert_eq!(accounts, 0);
                    assert_eq!(heads, 1);
                    assert_eq!(attempts, 0);
                }
                other => panic!("unexpected mode {other}"),
            }
        }
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn rejected_genesis_reserves_nothing_and_failed_commit(pool: PgPool) {
        let (unsigned, mut sigs, xid) = signed(&[120u8; 32], 1, None, vec![]);
        sigs[0].sig[0] ^= 0xff;
        let store = NativeAuthority::new(pool.clone());
        let key = [9u8; 16];
        let bad = store
            .ingest_candidate(&unsigned, &sigs, true, Some(&key))
            .await
            .unwrap();
        assert!(matches!(bad.outcome, Outcome::Rejected(_)));
        let enrolled: i64 =
            sqlx::query_scalar("SELECT COUNT(*)::bigint FROM authority_enrollments WHERE xid = $1")
                .bind(xid.as_slice())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(enrolled, 0);
        sqlx::query("INSERT INTO accounts (xid) VALUES ($1)")
            .bind(xid.as_slice())
            .execute(&pool)
            .await
            .unwrap();

        let (good, good_s, xid2) = signed(&[121u8; 32], 1, None, vec![]);
        store
            .ingest_candidate(&good, &good_s, true, None)
            .await
            .unwrap();
        let dup = store
            .ingest_candidate(&good, &good_s, true, None)
            .await
            .unwrap();
        assert!(matches!(dup.outcome, Outcome::Duplicate));
        let attempts: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::bigint FROM native_authority_attempts WHERE idem_key = $1",
        )
        .bind(key.as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(attempts, 0);

        sqlx::query(
            "CREATE FUNCTION natest_fail_seq2() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
               IF NEW.seq = 2 THEN
                 RAISE EXCEPTION 'natest fail at commit';
               END IF;
               RETURN NEW;
             END $$",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "CREATE CONSTRAINT TRIGGER natest_fail_seq2
             AFTER INSERT ON native_authority_records
             DEFERRABLE INITIALLY DEFERRED
             FOR EACH ROW EXECUTE FUNCTION natest_fail_seq2()",
        )
        .execute(&pool)
        .await
        .unwrap();
        let prev = sha256(&good);
        let (next, next_s, _) = signed(&[121u8; 32], 2, Some(prev), vec![]);
        let fail_key = [8u8; 16];
        let err = store
            .ingest_candidate(&next, &next_s, true, Some(&fail_key))
            .await
            .unwrap_err();
        assert!(matches!(err, StoreError::Sql(_)));
        let head = store.status(&xid2).await.unwrap().unwrap();
        assert_eq!(head.head_seq, 1);
        let history = store.public_history(&xid2).await.unwrap().unwrap();
        assert_eq!(history.chain.len(), 1);
        assert_eq!(history.chain[0].unsigned, good);
        let failed_attempts: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::bigint FROM native_authority_attempts WHERE idem_key = $1",
        )
        .bind(fail_key.as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(failed_attempts, 0);
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn pins_nonempty_immutable_and_bad_runs(pool: PgPool) {
        let secret = [130u8; 32];
        let (genesis, sigs, xid) = signed(&secret, 1, None, vec![]);
        let store = NativeAuthority::new(pool.clone());
        store
            .ingest_candidate(&genesis, &sigs, true, None)
            .await
            .unwrap();
        let head_before = store.status(&xid).await.unwrap().unwrap();
        let hist_before = store.public_history(&xid).await.unwrap().unwrap();
        let refused = store.install_pin(&xid, 2, &[1u8; 32]).await.unwrap();
        assert!(matches!(
            refused.outcome,
            Outcome::Rejected(ref r) if r == "pin-install-nonempty"
        ));
        assert_eq!(store.status(&xid).await.unwrap().unwrap(), head_before);
        let hist_after = store.public_history(&xid).await.unwrap().unwrap();
        assert_eq!(hist_after.chain.len(), hist_before.chain.len());
        assert_eq!(hist_after.chain[0].unsigned, hist_before.chain[0].unsigned);
        assert_eq!(
            hist_after.chain[0].sigs[0].alg,
            hist_before.chain[0].sigs[0].alg
        );
        assert_eq!(
            hist_after.chain[0].sigs[0].sig,
            hist_before.chain[0].sigs[0].sig
        );
        assert!(hist_after.handoff.is_none());
        assert!(hist_after.evidence.is_empty());

        let (stray, stray_s, stray_x) = signed(&[132u8; 32], 1, None, vec![]);
        let first = store.install_pin(&stray_x, 1, &[2u8; 32]).await.unwrap();
        assert!(matches!(first.outcome, Outcome::Accepted));
        let second = store.install_pin(&stray_x, 1, &[3u8; 32]).await.unwrap();
        assert!(matches!(
            second.outcome,
            Outcome::Rejected(ref r) if r == "pin-immutable"
        ));
        assert_eq!(
            store
                .status(&stray_x)
                .await
                .unwrap()
                .unwrap()
                .pin
                .unwrap()
                .1,
            [2u8; 32]
        );
        let ordinary = store
            .ingest_candidate(&stray, &stray_s, true, None)
            .await
            .unwrap();
        assert!(matches!(
            ordinary.outcome,
            Outcome::Rejected(ref r) if r == "pin-required"
        ));
        assert!(
            store
                .public_history(&stray_x)
                .await
                .unwrap()
                .unwrap()
                .chain
                .is_empty()
        );

        let bad_sig_secret = [170u8; 32];
        let (r1, s1, x_sig) = signed(&bad_sig_secret, 1, None, vec![]);
        let (r2, mut s2, _) = signed(&bad_sig_secret, 2, Some(sha256(&r1)), vec![]);
        s2[0].sig[0] ^= 1;
        let (r3, s3, _) = signed(&bad_sig_secret, 3, Some(sha256(&r2)), vec![]);
        store.install_pin(&x_sig, 3, &sha256(&r3)).await.unwrap();
        let run_bad: [(&[u8], &[RawSig]); 3] = [(&r1, &s1), (&r2, &s2), (&r3, &s3)];
        let got = store
            .ingest_pinned_run(&x_sig, &run_bad, true, None, &RunLimits::default())
            .await
            .unwrap();
        assert!(matches!(got.outcome, Outcome::Rejected(_)));

        let link_secret = [171u8; 32];
        let (g2, s2, x2) = signed(&link_secret, 1, None, vec![]);
        let (linked, linked_s, _) = signed(&link_secret, 2, Some([9u8; 32]), vec![]);
        let (final_link, final_link_s, _) = signed(&link_secret, 3, Some(sha256(&linked)), vec![]);
        store
            .install_pin(&x2, 3, &sha256(&final_link))
            .await
            .unwrap();
        let run_link: [(&[u8], &[RawSig]); 3] = [
            (&g2, &s2),
            (&linked, &linked_s),
            (&final_link, &final_link_s),
        ];
        let unlinked = store
            .ingest_pinned_run(&x2, &run_link, true, None, &RunLimits::default())
            .await
            .unwrap();
        assert!(matches!(
            unlinked.outcome,
            Outcome::Unlinked | Outcome::Rejected(_)
        ));

        let commit_secret = [172u8; 32];
        let (g3, s3, x3) = signed(&commit_secret, 1, None, vec![]);
        let (middle, middle_s, _) =
            signed_next(&commit_secret, 2, Some(sha256(&g3)), [1u8; 32], vec![]);
        let (final_commit, final_commit_s, _) =
            signed(&commit_secret, 3, Some(sha256(&middle)), vec![]);
        store
            .install_pin(&x3, 3, &sha256(&final_commit))
            .await
            .unwrap();
        let run_commit: [(&[u8], &[RawSig]); 3] = [
            (&g3, &s3),
            (&middle, &middle_s),
            (&final_commit, &final_commit_s),
        ];
        let broken = store
            .ingest_pinned_run(&x3, &run_commit, true, None, &RunLimits::default())
            .await
            .unwrap();
        assert!(matches!(broken.outcome, Outcome::Rejected(_)));
        for xid in [x_sig, x2, x3] {
            let rows: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::bigint FROM native_authority_records WHERE xid = $1",
            )
            .bind(xid.as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(rows, 0);
            let head = store.status(&xid).await.unwrap().unwrap();
            assert_eq!(head.head_seq, 0);
            assert!(matches!(
                store.authority_snapshot(&xid, 1, true).await.unwrap(),
                Authority::None { .. }
            ));
        }
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn immutability_corrupt_register_and_columns(pool: PgPool) {
        let (genesis, sigs, xid) = signed(&[140u8; 32], 1, None, vec![]);
        let store = NativeAuthority::new(pool.clone());
        store
            .ingest_candidate(&genesis, &sigs, true, None)
            .await
            .unwrap();
        for sql in [
            "UPDATE native_authority_records SET seq = seq WHERE xid = $1",
            "DELETE FROM native_authority_records WHERE xid = $1",
            "UPDATE authority_enrollments SET mode = mode WHERE xid = $1",
            "DELETE FROM authority_enrollments WHERE xid = $1",
            "DELETE FROM native_authority_heads WHERE xid = $1",
            "UPDATE native_authority_heads SET head_seq = 0, head_digest = NULL WHERE xid = $1",
        ] {
            let err = sqlx::query(sql)
                .bind(xid.as_slice())
                .execute(&pool)
                .await
                .unwrap_err();
            let sqlx::Error::Database(db) = err else {
                panic!("expected database error");
            };
            assert_eq!(db.code().as_deref(), Some("IKA02"));
        }
        let (a, a_s, _) = signed(
            &[140u8; 32],
            2,
            Some(sha256(&genesis)),
            vec![op(device().0, Some(1))],
        );
        let (b, b_s, _) = signed(
            &[140u8; 32],
            2,
            Some(sha256(&genesis)),
            vec![op(device().0, Some(2))],
        );
        store.ingest_candidate(&a, &a_s, true, None).await.unwrap();
        store.ingest_candidate(&b, &b_s, true, None).await.unwrap();
        let err = sqlx::query(
            "UPDATE native_authority_heads SET status = 'active', fork_seq = NULL, evidence_count = 0 WHERE xid = $1",
        )
        .bind(xid.as_slice())
        .execute(&pool)
        .await
        .unwrap_err();
        let sqlx::Error::Database(db) = err else {
            panic!("expected database error");
        };
        assert_eq!(db.code().as_deref(), Some("IKA02"));

        let (cg, cs, cx) = signed(&[141u8; 32], 1, None, vec![]);
        store.ingest_candidate(&cg, &cs, true, None).await.unwrap();
        let junk = b"not-a-record".to_vec();
        sqlx::query(
            "INSERT INTO native_authority_records (xid, digest, kind, seq, unsigned, sigs)
             VALUES ($1, $2, 'chain', 2, $3, $4)",
        )
        .bind(cx.as_slice())
        .bind(sha256(&junk).as_slice())
        .bind(&junk)
        .bind(encode_sigs(&cs))
        .execute(&pool)
        .await
        .unwrap();
        let before: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::bigint FROM native_authority_records WHERE xid = $1",
        )
        .bind(cx.as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
        let (next, next_s, _) = signed(&[141u8; 32], 2, Some(sha256(&cg)), vec![]);
        let err = store
            .ingest_candidate(&next, &next_s, true, None)
            .await
            .unwrap_err();
        assert!(matches!(err, StoreError::Corrupt));
        let after: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::bigint FROM native_authority_records WHERE xid = $1",
        )
        .bind(cx.as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(before, after);
        assert_eq!(store.status(&cx).await.unwrap().unwrap().head_seq, 1);

        let expected = [
            ("authority_enrollments", vec!["enrolled_at", "mode", "xid"]),
            (
                "native_authority_attempts",
                vec!["created_at", "idem_key", "outcome", "request_digest", "xid"],
            ),
            (
                "native_authority_heads",
                vec![
                    "authority_if_sound",
                    "authority_if_unsound",
                    "evidence_count",
                    "fork_seq",
                    "handoff_digest",
                    "head_digest",
                    "head_seq",
                    "pin_digest",
                    "pin_seq",
                    "status",
                    "updated_at",
                    "xid",
                ],
            ),
            (
                "native_authority_records",
                vec![
                    "digest",
                    "kind",
                    "ordinal",
                    "seq",
                    "sigs",
                    "stored_at",
                    "unsigned",
                    "xid",
                ],
            ),
        ];
        for (table, want) in expected {
            let mut cols: Vec<String> = sqlx::query_scalar(
                "SELECT column_name FROM information_schema.columns \
                 WHERE table_schema = 'public' AND table_name = $1 ORDER BY column_name",
            )
            .bind(table)
            .fetch_all(&pool)
            .await
            .unwrap();
            cols.sort();
            assert_eq!(cols, want);
            assert!(cols.iter().all(|c| {
                !c.contains("secret") && !c.contains("private") && !c.contains("blob")
            }));
        }
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn public_history_and_classical_policy(pool: PgPool) {
        let (device_pk, _) = device();
        let key = [4u8; 16];
        let (genesis, sigs, xid) = signed(&[150u8; 32], 1, None, vec![op(device_pk.clone(), None)]);
        let store = NativeAuthority::new(pool.clone());
        store
            .ingest_candidate(&genesis, &sigs, true, Some(&key))
            .await
            .unwrap();
        let prev = sha256(&genesis);
        let (next, next_s, _) = signed(
            &[150u8; 32],
            2,
            Some(prev),
            vec![op(device_pk.clone(), None)],
        );
        store
            .ingest_candidate(&next, &next_s, true, None)
            .await
            .unwrap();
        let history = store.public_history(&xid).await.unwrap().unwrap();
        assert_eq!(history.chain[0].unsigned, genesis);
        assert_eq!(history.chain[0].sigs.len(), sigs.len());
        assert_eq!(history.chain[0].sigs[0].alg, sigs[0].alg);
        assert_eq!(history.chain[0].sigs[0].sig, sigs[0].sig);
        assert_eq!(history.chain[1].unsigned, next);
        assert_eq!(history.chain[1].sigs.len(), next_s.len());
        assert_eq!(history.chain[1].sigs[0].alg, next_s[0].alg);
        assert_eq!(history.chain[1].sigs[0].sig, next_s[0].sig);
        assert_eq!(history.head_digest, Some(sha256(&next)));
        let mut verifier = identikey_auth::native_state::NativeState::new();
        for rec in &history.chain {
            assert_eq!(verifier.observe(&rec.unsigned, &rec.sigs, true), "accepted");
        }
        let summary = verifier.summary(true);
        assert_eq!(summary.status, history.status);
        assert_eq!(summary.head_seq, history.head_seq);
        let digest = history.head_digest.expect("head");
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(summary.head_digest.as_deref(), Some(hex.as_str()));
        assert!(
            history
                .head_operational
                .iter()
                .any(|op| op.key == device_pk)
        );

        let quiet = store.authority_snapshot(&xid, 1, false).await.unwrap();
        assert!(matches!(
            quiet,
            Authority::None { reason, .. } if reason == "classical-unsound"
        ));
        let rows_before: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::bigint FROM native_authority_records WHERE xid = $1",
        )
        .bind(xid.as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
        let (more, more_s, _) = signed(&[150u8; 32], 3, Some(sha256(&next)), vec![]);
        let refused = store
            .ingest_candidate(&more, &more_s, false, None)
            .await
            .unwrap();
        assert!(matches!(
            refused.outcome,
            Outcome::Rejected(ref r) if r == "classical-unsound"
        ));
        let rows_after: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::bigint FROM native_authority_records WHERE xid = $1",
        )
        .bind(xid.as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(rows_before, rows_after);
        let back = store.authority_snapshot(&xid, 1, true).await.unwrap();
        assert!(back.permits("ed25519", &device_pk, "auth", 1));
    }

    fn hybrid_record(
        classical: &[u8; 32],
        pq_secret: &fips204::ml_dsa_87::PrivateKey,
        pq_public: &[u8],
        seq: u64,
        prev: Option<[u8; 32]>,
    ) -> (Vec<u8>, Vec<RawSig>, [u8; 32]) {
        use fips204::traits::Signer as _;
        let pk = ed25519_dalek::SigningKey::from_bytes(classical)
            .verifying_key()
            .to_bytes();
        let xid = xid_for_ed25519(&pk);
        let mut fields = vec![
            ("v".into(), Value::Uint(2)),
            ("seq".into(), Value::Uint(seq)),
            ("xid".into(), Value::Bytes(xid.to_vec())),
            (
                "control".into(),
                Value::Map(vec![
                    (
                        "classical".into(),
                        Value::Map(vec![
                            ("alg".into(), Value::Text("ed25519".into())),
                            ("key".into(), Value::Bytes(pk.to_vec())),
                        ]),
                    ),
                    (
                        "pq".into(),
                        Value::Map(vec![
                            ("alg".into(), Value::Text("ml-dsa-87".into())),
                            ("key".into(), Value::Bytes(pq_public.to_vec())),
                        ]),
                    ),
                ]),
            ),
            ("operational".into(), Value::Array(vec![])),
        ];
        if let Some(prev) = prev {
            fields.push(("prev".into(), Value::Bytes(prev.to_vec())));
        }
        let unsigned = Value::Map(fields).to_bytes();
        let msg = domain_payload(&unsigned);
        let pq_sig = pq_secret.try_sign(&msg, &[]).expect("ml-dsa-87 sign");
        (
            unsigned,
            vec![
                RawSig {
                    alg: "ed25519".into(),
                    sig: sign(classical, &msg),
                },
                RawSig {
                    alg: "ml-dsa-87".into(),
                    sig: pq_sig.to_vec(),
                },
            ],
            xid,
        )
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn hybrid_policy_keeps_authority_and_replay_1000(pool: PgPool) {
        use fips204::traits::SerDes as _;
        let (pq_pk, pq_sk) = fips204::ml_dsa_87::try_keygen().expect("ml-dsa-87 keygen");
        let pq_public = pq_pk.into_bytes();
        let (unsigned, sigs, xid) = hybrid_record(&[160u8; 32], &pq_sk, &pq_public, 1, None);
        let store = NativeAuthority::new(pool.clone());
        let got = store
            .ingest_candidate(&unsigned, &sigs, true, None)
            .await
            .unwrap();
        assert!(matches!(got.outcome, Outcome::Accepted));
        let snap = store.authority_snapshot(&xid, 1, false).await.unwrap();
        assert!(matches!(snap, Authority::Active { .. }));
        let history = store.public_history(&xid).await.unwrap().unwrap();
        assert_eq!(history.chain[0].sigs.len(), 2);
        assert_eq!(history.chain[0].sigs[1].alg, "ml-dsa-87");

        let mut built = identikey_auth::native_state::NativeState::new();
        let mut prev = None;
        let mut rows = Vec::new();
        let chain_secret = [161u8; 32];
        for seq in 1..=1000u64 {
            let (bytes, rec_sigs, chain_xid) =
                hybrid_record(&chain_secret, &pq_sk, &pq_public, seq, prev);
            assert_eq!(
                built.observe(&bytes, &rec_sigs, true),
                "accepted",
                "seq {seq}"
            );
            prev = Some(sha256(&bytes));
            rows.push((seq, bytes, rec_sigs, chain_xid));
        }
        let summary = built.summary(true);
        let unsound = built.summary(false);
        let chain_xid = rows[0].3;
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("INSERT INTO authority_enrollments (xid, mode) VALUES ($1, 'native-v2')")
            .bind(chain_xid.as_slice())
            .execute(&mut *tx)
            .await
            .unwrap();
        for (seq, bytes, rec_sigs, xid) in &rows {
            sqlx::query(
                "INSERT INTO native_authority_records (xid, digest, kind, seq, unsigned, sigs)
                 VALUES ($1, $2, 'chain', $3, $4, $5)",
            )
            .bind(xid.as_slice())
            .bind(sha256(bytes).as_slice())
            .bind(i64::try_from(*seq).unwrap())
            .bind(bytes)
            .bind(encode_sigs(rec_sigs))
            .execute(&mut *tx)
            .await
            .unwrap();
        }
        let head = sha256(&rows.last().unwrap().1);
        sqlx::query(
            "INSERT INTO native_authority_heads
                (xid, status, head_seq, head_digest, evidence_count,
                 authority_if_sound, authority_if_unsound)
             VALUES ($1, 'active', 1000, $2, 0, $3, $4)",
        )
        .bind(chain_xid.as_slice())
        .bind(head.as_slice())
        .bind(head.as_slice())
        .bind(if unsound.authority.is_some() {
            Some(head.to_vec())
        } else {
            None
        })
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(summary.head_seq, 1000);
        let elapsed = store.replay_elapsed(&chain_xid).await.unwrap();
        assert!(
            elapsed.as_secs() < 180,
            "hybrid_1000_replay_ms={}",
            elapsed.as_millis()
        );
        let _ = summary;
    }

    /// The replay figures design section 5 asks for (quf.7): the time one
    /// state-changing ingest holds the head lock, for a chain of 1,000
    /// records signed with Ed25519 only, and one signed with Ed25519 and
    /// ML-DSA-87. It prints; it asserts nothing about speed. Run it in a
    /// release build:
    ///
    ///   cargo test --release -p identikey-keys --lib -- --ignored \
    ///       replay_figures --nocapture
    #[sqlx::test(migrator = "crate::MIGRATOR")]
    #[ignore = "a measurement, run by hand in a release build"]
    async fn replay_figures(pool: PgPool) {
        use fips204::traits::SerDes as _;
        const N: u64 = 1_000;
        let (pq_pk, pq_sk) = fips204::ml_dsa_87::try_keygen().expect("ml-dsa-87 keygen");
        let pq_public = pq_pk.into_bytes();
        let store = NativeAuthority::new(pool.clone());
        for (label, hybrid) in [("ed25519", false), ("ed25519+ml-dsa-87", true)] {
            let secret = if hybrid { [181u8; 32] } else { [180u8; 32] };
            let mut prev = None;
            let mut rows = Vec::new();
            let mut state = identikey_auth::native_state::NativeState::new();
            let mut verify = std::time::Duration::ZERO;
            let mut bytes = 0usize;
            for seq in 1..=N {
                let (unsigned, sigs, xid) = if hybrid {
                    hybrid_record(&secret, &pq_sk, &pq_public, seq, prev)
                } else {
                    signed(&secret, seq, prev, vec![op(device().0, None)])
                };
                let started = std::time::Instant::now();
                assert_eq!(state.observe(&unsigned, &sigs, true), "accepted", "{label} {seq}");
                verify += started.elapsed();
                bytes += unsigned.len() + sigs.iter().map(|s| s.sig.len()).sum::<usize>();
                prev = Some(sha256(&unsigned));
                rows.push((seq, unsigned, sigs, xid));
            }
            let xid = rows[0].3;
            let unsound = state.summary(false);
            let mut tx = pool.begin().await.unwrap();
            sqlx::query("INSERT INTO authority_enrollments (xid, mode) VALUES ($1, 'native-v2')")
                .bind(xid.as_slice())
                .execute(&mut *tx)
                .await
                .unwrap();
            for (seq, unsigned, sigs, _) in &rows[..rows.len() - 1] {
                sqlx::query(
                    "INSERT INTO native_authority_records (xid, digest, kind, seq, unsigned, sigs)
                     VALUES ($1, $2, 'chain', $3, $4, $5)",
                )
                .bind(xid.as_slice())
                .bind(sha256(unsigned).as_slice())
                .bind(i64::try_from(*seq).unwrap())
                .bind(unsigned)
                .bind(encode_sigs(sigs))
                .execute(&mut *tx)
                .await
                .unwrap();
            }
            // The head is the record before the last, so the last can be
            // ingested through the real path.
            let head = sha256(&rows[rows.len() - 2].1);
            sqlx::query(
                "INSERT INTO native_authority_heads
                    (xid, status, head_seq, head_digest, evidence_count,
                     authority_if_sound, authority_if_unsound)
                 VALUES ($1, 'active', $2, $3, 0, $4, $5)",
            )
            .bind(xid.as_slice())
            .bind(i64::try_from(N - 1).unwrap())
            .bind(head.as_slice())
            .bind(head.as_slice())
            .bind(unsound.authority.is_some().then(|| head.to_vec()))
            .execute(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.unwrap();
            let replay = store.replay_elapsed(&xid).await.unwrap();
            let last = rows.last().unwrap();
            let started = std::time::Instant::now();
            let got = store.ingest_candidate(&last.1, &last.2, true, None).await.unwrap();
            let ingest = started.elapsed();
            assert!(matches!(got.outcome, Outcome::Accepted), "{:?}", got.outcome);
            println!(
                "replay_figures alg={label} records={N} bytes={bytes} \
                 verify_in_memory_ms={} store_replay_under_lock_ms={} one_ingest_at_{N}_ms={} \
                 per_record_us={}",
                verify.as_millis(),
                replay.as_millis(),
                ingest.as_millis(),
                replay.as_micros() / u128::from(N - 1),
            );
        }
    }

    /// Three linked records of one identity.
    fn run_of_three(secret: &[u8; 32]) -> (Vec<(Vec<u8>, Vec<RawSig>)>, [u8; 32]) {
        let mut out = Vec::new();
        let mut prev = None;
        let mut xid = [0u8; 32];
        for seq in 1..=3u64 {
            let (bytes, sigs, id) = signed(secret, seq, prev, vec![op(device().0, None)]);
            prev = Some(sha256(&bytes));
            xid = id;
            out.push((bytes, sigs));
        }
        (out, xid)
    }

    async fn rows_for(pool: &PgPool, xid: &[u8; 32]) -> (i64, i64, i64) {
        let one = |sql: &'static str| {
            let pool = pool.clone();
            let xid = xid.to_vec();
            async move {
                sqlx::query_scalar::<_, i64>(sql)
                    .bind(xid)
                    .fetch_one(&pool)
                    .await
                    .unwrap()
            }
        };
        (
            one("SELECT COUNT(*) FROM authority_enrollments WHERE xid = $1").await,
            one("SELECT COUNT(*) FROM native_authority_heads WHERE xid = $1").await,
            one("SELECT COUNT(*) FROM native_authority_records WHERE xid = $1").await,
        )
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn a_chain_run_is_stored_whole(pool: PgPool) {
        let store = NativeAuthority::new(pool.clone());
        let (run, xid) = run_of_three(&[171u8; 32]);
        let view: Vec<(&[u8], &[RawSig])> =
            run.iter().map(|(b, s)| (b.as_slice(), s.as_slice())).collect();
        // The first record alone, then the other two as one run.
        let got = store.ingest_chain_run(&xid, &view[..1], true).await.unwrap();
        assert!(matches!(got.outcome, Outcome::Accepted));
        let got = store.ingest_chain_run(&xid, &view[1..], true).await.unwrap();
        assert!(matches!(got.outcome, Outcome::Accepted));
        let head = got.head.unwrap();
        assert_eq!((head.head_seq, head.head_digest), (3, Some(sha256(&run[2].0))));
        assert_eq!(rows_for(&pool, &xid).await, (1, 1, 3));
        // The same run again is not accepted, and changes nothing.
        let got = store.ingest_chain_run(&xid, &view[1..], true).await.unwrap();
        assert!(matches!(got.outcome, Outcome::Duplicate));
        assert_eq!(rows_for(&pool, &xid).await, (1, 1, 3));
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn a_chain_run_that_stops_stores_nothing(pool: PgPool) {
        let store = NativeAuthority::new(pool.clone());
        let (mut run, xid) = run_of_three(&[172u8; 32]);
        // The second record's signature does not verify.
        run[1].1[0].sig[0] ^= 1;
        let view: Vec<(&[u8], &[RawSig])> =
            run.iter().map(|(b, s)| (b.as_slice(), s.as_slice())).collect();
        let got = store.ingest_chain_run(&xid, &view, true).await.unwrap();
        assert!(matches!(got.outcome, Outcome::Rejected(_)), "{:?}", got.outcome);
        // Not the first record, not a head row, not the enrollment.
        assert_eq!(rows_for(&pool, &xid).await, (0, 0, 0));
        assert_eq!(store.authority_mode(&xid).await.unwrap(), None);

        // A record of another identity inside the run.
        let (other, _) = run_of_three(&[173u8; 32]);
        let (good, xid) = run_of_three(&[172u8; 32]);
        let mixed: Vec<(&[u8], &[RawSig])> = vec![
            (good[0].0.as_slice(), good[0].1.as_slice()),
            (other[1].0.as_slice(), other[1].1.as_slice()),
        ];
        let got = store.ingest_chain_run(&xid, &mixed, true).await.unwrap();
        assert!(matches!(got.outcome, Outcome::Rejected(_)));
        assert_eq!(rows_for(&pool, &xid).await, (0, 0, 0));
    }

    /// The database fails on the second missing record, after the first
    /// was inserted in the same transaction. Nothing of the run remains.
    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn a_chain_run_that_fails_in_the_database_stores_nothing(pool: PgPool) {
        let store = NativeAuthority::new(pool.clone());
        let (run, xid) = run_of_three(&[174u8; 32]);
        let view: Vec<(&[u8], &[RawSig])> =
            run.iter().map(|(b, s)| (b.as_slice(), s.as_slice())).collect();
        store.ingest_chain_run(&xid, &view[..1], true).await.unwrap();
        let before = rows_for(&pool, &xid).await;
        let head_before = store.status(&xid).await.unwrap().unwrap();
        sqlx::raw_sql(
            "CREATE FUNCTION test_fail_at_three() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
                 IF NEW.seq = 3 THEN RAISE EXCEPTION 'injected'; END IF;
                 RETURN NEW;
             END; $$;
             CREATE TRIGGER test_fail_at_three BEFORE INSERT ON native_authority_records
                 FOR EACH ROW EXECUTE FUNCTION test_fail_at_three();",
        )
        .execute(&pool)
        .await
        .unwrap();
        // Records 2 and 3 are missing. 2 inserts, 3 fails.
        let got = store.ingest_chain_run(&xid, &view[1..], true).await;
        assert!(got.is_err(), "the store error reaches the caller");
        assert_eq!(rows_for(&pool, &xid).await, before);
        let head_after = store.status(&xid).await.unwrap().unwrap();
        assert_eq!(
            (head_after.head_seq, head_after.head_digest),
            (head_before.head_seq, head_before.head_digest)
        );
        // With the fault removed the same run is stored whole.
        sqlx::raw_sql("DROP TRIGGER test_fail_at_three ON native_authority_records")
            .execute(&pool)
            .await
            .unwrap();
        let got = store.ingest_chain_run(&xid, &view[1..], true).await.unwrap();
        assert!(matches!(got.outcome, Outcome::Accepted));
        assert_eq!(rows_for(&pool, &xid).await, (1, 1, 3));
    }

    /// Recheck C1. Once the run is committed the answer is `accepted`:
    /// nothing that can fail runs after the commit. The pool here has one
    /// connection, and another task takes it the moment the transaction
    /// gives it back and keeps it, so any statement after the commit
    /// would time out waiting for a connection.
    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn a_committed_chain_run_needs_nothing_after_the_commit(
        opts: sqlx::postgres::PgPoolOptions,
        connect: sqlx::postgres::PgConnectOptions,
    ) {
        let pool = opts
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_secs(2))
            .connect_with(connect)
            .await
            .unwrap();
        let store = NativeAuthority::new(pool.clone());
        let (run, xid) = run_of_three(&[176u8; 32]);
        let first = pool.acquire().await.unwrap();
        let ingest = tokio::spawn(async move {
            let view: Vec<(&[u8], &[RawSig])> =
                run.iter().map(|(b, s)| (b.as_slice(), s.as_slice())).collect();
            store.ingest_chain_run(&xid, &view, true).await
        });
        // The run is now waiting for the connection, and the thief behind it.
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        let (took, taken) = tokio::sync::oneshot::channel::<()>();
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let thief_pool = pool.clone();
        let thief = tokio::spawn(async move {
            let conn = thief_pool.acquire().await.unwrap();
            let _ = took.send(());
            let _ = released.await;
            drop(conn);
        });
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        drop(first);
        let got = ingest.await.unwrap();
        // The thief has the connection: the run ended before it was free
        // again, or never needed it.
        taken.await.unwrap();
        let got = got.expect("a committed run is not an error");
        assert!(matches!(got.outcome, Outcome::Accepted));
        let head = got.head.expect("the head the transaction wrote");
        assert_eq!(head.head_seq, 3);
        release.send(()).unwrap();
        thief.await.unwrap();
        assert_eq!(rows_for(&pool, &xid).await, (1, 1, 3));
    }

    /// Recheck C1, the other side of the boundary: when the commit itself
    /// is refused by the database, the error reaches the caller and
    /// nothing is stored, not even the enrollment.
    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn a_chain_run_whose_commit_fails_stores_nothing(pool: PgPool) {
        let store = NativeAuthority::new(pool.clone());
        let (run, xid) = run_of_three(&[177u8; 32]);
        let view: Vec<(&[u8], &[RawSig])> =
            run.iter().map(|(b, s)| (b.as_slice(), s.as_slice())).collect();
        sqlx::raw_sql(
            "CREATE FUNCTION test_fail_commit() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'injected at commit'; END; $$;
             CREATE CONSTRAINT TRIGGER test_fail_commit AFTER INSERT ON native_authority_records
                 DEFERRABLE INITIALLY DEFERRED
                 FOR EACH ROW EXECUTE FUNCTION test_fail_commit();",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert!(store.ingest_chain_run(&xid, &view, true).await.is_err());
        assert_eq!(rows_for(&pool, &xid).await, (0, 0, 0));
        assert_eq!(store.authority_mode(&xid).await.unwrap(), None);
        sqlx::raw_sql("DROP TRIGGER test_fail_commit ON native_authority_records")
            .execute(&pool)
            .await
            .unwrap();
        let got = store.ingest_chain_run(&xid, &view, true).await.unwrap();
        assert!(matches!(got.outcome, Outcome::Accepted));
        assert_eq!(got.head.unwrap().head_seq, 3);
        assert_eq!(rows_for(&pool, &xid).await, (1, 1, 3));
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn a_served_marker_belongs_to_its_base(pool: PgPool) {
        let store = NativeAuthority::new(pool.clone());
        let (run, xid) = run_of_three(&[175u8; 32]);
        store
            .ingest_candidate(&run[0].0, &run[0].1, true, None)
            .await
            .unwrap();
        store.declare(&xid, "https://a.example").await.unwrap();
        store.declare(&xid, "https://a.example").await.unwrap();
        assert_eq!(store.declared("https://a.example").await.unwrap(), vec![xid]);
        assert!(store.declared("https://c.example").await.unwrap().is_empty());
        store.declare(&xid, "https://c.example").await.unwrap();
        assert_eq!(store.declared("https://c.example").await.unwrap(), vec![xid]);
        // The row is permanent.
        assert!(sqlx::query("DELETE FROM native_history_served")
            .execute(&pool)
            .await
            .is_err());
        assert!(sqlx::query("UPDATE native_history_served SET base = 'https://x.example'")
            .execute(&pool)
            .await
            .is_err());
    }

    #[test]
    fn table_names_stay_in_the_module() {
        let crate_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let root = crate_dir.join("../..");
        let needles = [
            "authority_enrollments",
            "native_authority_heads",
            "native_authority_records",
            "native_authority_attempts",
        ];
        let allowed = [
            "native_authority.rs",
            "0014_native_authority.sql",
            "0015_native_authority_superseded_conflict.sql",
            // Foreign keys to the enrollment table only.
            "0019_native_history_documents.sql",
        ];
        // One file by its exact path, tests only: it counts rows to show
        // a refused request stored nothing, and puts a failing trigger
        // on the record table.
        let allowed_paths = ["crates/identikey-server/src/native_history_tests.rs"];
        let mut stack = vec![root];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if path.is_dir() {
                    if name == "target" || name == "node_modules" || name.starts_with('.') {
                        continue;
                    }
                    stack.push(path);
                    continue;
                }
                let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
                if ext != "rs" && ext != "sql" {
                    continue;
                }
                let text = std::fs::read_to_string(&path).unwrap_or_default();
                if needles.iter().any(|n| text.contains(n)) {
                    let exact = allowed_paths
                        .iter()
                        .any(|p| path.canonicalize().ok() == crate_dir.join("../..").join(p).canonicalize().ok());
                    assert!(allowed.contains(&name) || exact, "{}", path.display());
                }
            }
        }
    }
}

fn encode_head(major: u8, n: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    if n < 24 {
        out.push(prefix | u8::try_from(n).unwrap_or(0));
    } else if n <= u64::from(u8::MAX) {
        out.push(prefix | 24);
        out.push(u8::try_from(n).unwrap_or(0));
    } else if n <= u64::from(u16::MAX) {
        out.push(prefix | 25);
        out.extend_from_slice(&u16::try_from(n).unwrap_or(0).to_be_bytes());
    } else if n <= u64::from(u32::MAX) {
        out.push(prefix | 26);
        out.extend_from_slice(&u32::try_from(n).unwrap_or(0).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

enum Kind {
    Chain,
    Handoff,
    Evidence,
}

impl NativeAuthority {
    async fn apply(
        &self,
        xid: &[u8; 32],
        prepared: Vec<Prepared>,
        classical_sound: bool,
        idem_key: Option<&[u8]>,
        pinned: bool,
    ) -> Result<Ingested, StoreError> {
        let request_digest =
            request_digest(if pinned { "pinned-run" } else { "candidate" }, &prepared);
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET LOCAL synchronous_commit = on")
            .execute(&mut *tx)
            .await?;
        sqlx::query("SELECT set_config('lock_timeout', $1, true)")
            .bind(LOCK_TIMEOUT)
            .execute(&mut *tx)
            .await?;
        if pinned {
            let mode = read_mode(&mut tx, xid).await?;
            if mode != Some(Mode::NativeV2) {
                tx.rollback().await?;
                return Ok(rejected("pin-missing"));
            }
        } else {
            let mode = ensure_native(&mut tx, xid).await?;
            if mode != Mode::NativeV2 {
                tx.rollback().await?;
                return Ok(refused("authority-mode-hosted"));
            }
        }
        let head = match lock_head(&mut tx, xid).await {
            Ok(h) => h,
            Err(StoreError::Sql(err)) => return Err(map_busy(err)),
            Err(err) => return Err(err),
        };
        if pinned && head.pin.is_none() {
            tx.rollback().await?;
            return Ok(rejected("pin-missing"));
        }
        if let Some(key) = idem_key {
            if let Some(hit) = idempotency_hit(&mut tx, xid, key, &request_digest).await? {
                tx.rollback().await?;
                return Ok(Ingested {
                    outcome: hit,
                    head: Some(head),
                });
            }
        }
        let mut state = replay(&mut tx, xid, &head).await?;
        let verdict = if pinned {
            let view: Vec<(&[u8], &[RawSig])> = prepared
                .iter()
                .map(|p| (p.unsigned.as_slice(), p.sigs.as_slice()))
                .collect();
            state.observe_pinned_run(&view, classical_sound)
        } else {
            let one = prepared.first().ok_or(StoreError::Corrupt)?;
            state.observe(&one.unsigned, &one.sigs, classical_sound)
        };
        let outcome = Outcome::parse(&verdict);
        if !outcome.changes_state() {
            tx.rollback().await?;
            return Ok(Ingested {
                outcome,
                head: Some(head),
            });
        }
        let rows = if pinned {
            prepared
                .iter()
                .map(|p| (p, Kind::Chain))
                .collect::<Vec<_>>()
        } else {
            let kind = match outcome {
                Outcome::Accepted => Kind::Chain,
                Outcome::Superseded => Kind::Handoff,
                Outcome::Conflict | Outcome::Retained => Kind::Evidence,
                _ => return Err(StoreError::Corrupt),
            };
            let one = prepared.first().ok_or(StoreError::Corrupt)?;
            vec![(one, kind)]
        };
        for (row, kind) in rows {
            insert_record(&mut tx, row, kind).await?;
        }
        write_head(&mut tx, xid, &state).await?;
        if let Some(key) = idem_key {
            sqlx::query(
                "INSERT INTO native_authority_attempts (xid, idem_key, request_digest, outcome)
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(xid.as_slice())
            .bind(key)
            .bind(request_digest.as_slice())
            .bind(outcome.as_stored())
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await.map_err(map_busy)?;
        let head = self.status(xid).await?;
        Ok(Ingested { outcome, head })
    }
}

#[cfg(test)]
impl NativeAuthority {
    async fn replay_elapsed(&self, xid: &[u8; 32]) -> Result<std::time::Duration, StoreError> {
        let mut tx = self.pool.begin().await?;
        let head = lock_head(&mut tx, xid).await?;
        let started = std::time::Instant::now();
        replay(&mut tx, xid, &head).await?;
        Ok(started.elapsed())
    }
}
