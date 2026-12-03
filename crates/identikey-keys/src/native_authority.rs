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
    #[error("the call is not inside a transaction")]
    NoTransaction,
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

    pub async fn authority_for_update(
        conn: &mut PgConnection,
        xid: &[u8; 32],
        _now: u64,
        classical_sound: bool,
    ) -> Result<Authority, StoreError> {
        require_transaction(conn).await?;
        load_authority(conn, xid, classical_sound, true).await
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

async fn load_authority(
    conn: &mut PgConnection,
    xid: &[u8; 32],
    classical_sound: bool,
    lock: bool,
) -> Result<Authority, StoreError> {
    let mode: Option<String> =
        sqlx::query_scalar("SELECT mode FROM authority_enrollments WHERE xid = $1")
            .bind(xid.as_slice())
            .fetch_optional(&mut *conn)
            .await?;
    let Some(mode) = mode else {
        return Ok(Authority::Unknown);
    };
    if parse_mode(&mode)? != Mode::NativeV2 {
        return Ok(Authority::NotNative);
    }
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
    let row = row.ok_or(StoreError::Corrupt)?;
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
    let digest: Vec<u8> = row.try_get("head_digest")?;
    let unsigned: Vec<u8> = sqlx::query_scalar(
        "SELECT unsigned FROM native_authority_records WHERE xid = $1 AND digest = $2",
    )
    .bind(xid.as_slice())
    .bind(&digest)
    .fetch_one(&mut *conn)
    .await?;
    let operational = decode_operational(&unsigned)?;
    Ok(Authority::Active {
        xid: *xid,
        state: bytes32(&state)?,
        head_seq: u64::try_from(row.try_get::<i64, _>("head_seq")?)
            .map_err(|_| StoreError::Corrupt)?,
        operational,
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
        let store = NativeAuthority::new(pool);
        let key = [7u8; 16];
        let first = store
            .ingest_candidate(&genesis, &sigs, true, Some(&key))
            .await
            .unwrap();
        assert!(matches!(first.outcome, Outcome::Accepted));
        let retry = store
            .ingest_candidate(&genesis, &sigs, true, Some(&key))
            .await
            .unwrap();
        assert!(matches!(retry.outcome, Outcome::Accepted));
        let prev = sha256(&genesis);
        let (other, other_sigs, _) = signed(&[2u8; 32], 2, Some(prev), vec![]);
        let err = store
            .ingest_candidate(&other, &other_sigs, true, Some(&key))
            .await
            .unwrap_err();
        assert!(matches!(err, StoreError::IdempotencyKeyReuse));
        let history = store.public_history(&xid).await.unwrap().unwrap();
        assert_eq!(history.chain.len(), 1);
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

        let user = bc_components::PrivateKeyBase::new();
        let ours = bc_components::PrivateKeyBase::new();
        let doc = c2_native(&user, &ours).unwrap();
        let hosted = Xid::from(doc.xid()).as_bytes().to_vec();
        sqlx::query("INSERT INTO authority_enrollments (xid, mode) VALUES ($1, 'native-v2')")
            .bind(&hosted)
            .execute(&pool)
            .await
            .unwrap();
        let keys = KeysStore::from_pool(pool);
        let err = keys
            .create_managed(CustodyRung::C2, &doc, &[1u8; 16])
            .await
            .unwrap_err();
        assert!(matches!(err, KeysError::AuthorityModeCollision));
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

async fn require_transaction(conn: &mut PgConnection) -> Result<(), StoreError> {
    let inside: bool = sqlx::query_scalar("SELECT txid_current_if_assigned() IS NOT NULL")
        .fetch_one(&mut *conn)
        .await?;
    if inside {
        Ok(())
    } else {
        Err(StoreError::NoTransaction)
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
