//! The registrar role of `identikey-group-service-v1` (profile section 5).
//!
//! A registrar is trusted for nothing a verifier checks. It checks before it
//! stores, with the `identikey-group` verifier, keeps a served chain that
//! only grows, keeps rivals and serves them, and holds proposals. It is not
//! the ordering authority of any group: that is the group's witness.
//!
//! Choices this registrar makes where the profile leaves one: it does not
//! refuse retired evidence (it stores every rival that passes its check and
//! never answers `retired`), it does not forget superseded or expired
//! proposals, it attaches no head to a bundle, and it settles nothing for a
//! client.
//!
//! One request is one transaction. A request that can write takes its
//! group's turn (an advisory lock) before it reads anything, so two
//! requests for one group are handled one at a time and a refused request
//! leaves everything as it was.

mod prune;
mod store;

use std::sync::Arc;

use axum::{
    Router,
    extract::{Request, State},
    http::{Method, StatusCode},
    response::{IntoResponse, Response},
    routing::any,
};
use dcbor::{CBOR, Map};
use identikey_group::{
    Applied, Checked, Entry, Key, Presented, Reason, Rejected, UnreadableEntry, check_entry,
    check_founding, entry, key, replay,
    settle::{self, By, Receipt},
    why_unreadable,
};
use sqlx::{PgConnection, PgPool};

use crate::wire::{
    self, ErrorName, Placed, PlacedAs, ProposalView, RawProposal, RawSettled, RawSignature,
    Refusal, Service, Status, Tip,
};

pub use prune::{PruneOutcome, Pruned, prune_founding};
pub use store::{GROUP_LOCK_CLASS, POOL_LOCK_CLASS, group_lock_id};

/// The base path of the registrar on the server's origin. Its base URL `R`
/// is the origin followed by this.
pub const BASE_PATH: &str = "/group-registrar";
/// The environment variable that mounts the registrar. Exactly `1` mounts
/// it; any other value fails boot; unset leaves the base path at 404.
pub const FLAG: &str = "IDENTIKEY_GROUP_REGISTRAR";

/// Proposals at a group's tip with status `open` or `approved`. A new
/// proposal past it is refused `limit`; a merge into a held one is not.
pub const MAX_LIVE_PROPOSALS: i64 = 64;
/// Founding proposals not settled, over all groups.
pub const MAX_FOUNDING_PROPOSALS: i64 = 1_024;
/// The operator's maintenance deletes an unsettled founding proposal no
/// sooner than this long after it was first stored: 30 days.
pub const FOUNDING_RETENTION_SECS: u64 = 30 * 24 * 60 * 60;

/// The registrar's clock: Unix seconds. Tests inject one. Nothing assumes it
/// is monotonic or the same across processes.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// The system clock.
pub fn system_clock() -> Clock {
    Arc::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    })
}

/// A value of [`FLAG`] that is neither unset nor `1`.
#[derive(Debug, thiserror::Error)]
#[error("{FLAG} must be exactly `1` to mount the group registrar, or unset")]
pub struct FlagError;

/// Read [`FLAG`]: unset is off, exactly `1` is on, anything else is an
/// error that fails boot.
pub fn flag_from_env(value: Option<&str>) -> Result<bool, FlagError> {
    match value {
        None => Ok(false),
        Some("1") => Ok(true),
        Some(_) => Err(FlagError),
    }
}

/// What an operator configures. The limits are constants in v1.
#[derive(Clone, Debug, Default)]
pub struct Config {
    /// The base URL of the witness for a witness key, where the operator
    /// knows one. A hint and not authority (profile 2.3): it changes nothing
    /// the registrar stores or serves.
    pub witnesses: Vec<(Key, String)>,
}

/// The registrar. Cheap to clone.
#[derive(Clone)]
pub struct Registrar {
    pool: PgPool,
    clock: Clock,
    config: Arc<Config>,
}

impl Registrar {
    pub fn new(pool: PgPool, config: Config) -> Registrar {
        Registrar {
            pool,
            clock: system_clock(),
            config: Arc::new(config),
        }
    }

    /// The same registrar reading another clock.
    pub fn with_clock(mut self, clock: Clock) -> Registrar {
        self.clock = clock;
        self
    }

    /// The routes of profile section 4 under [`BASE_PATH`], and no others.
    /// Any other path or method under it answers `malformed`, so nothing
    /// under the base path reaches a fallback.
    pub fn router(self) -> Router {
        Router::new()
            .route(BASE_PATH, any(serve))
            .route(&format!("{BASE_PATH}/"), any(serve))
            .route(&format!("{BASE_PATH}/{{*rest}}"), any(serve))
            .with_state(self)
    }

    fn now(&self) -> u64 {
        (self.clock)()
    }
}

/// The base path when the registrar is off: it and everything under it
/// answer 404, and no registrar table is read or written.
pub fn off_router() -> Router {
    let off = || async { StatusCode::NOT_FOUND };
    Router::new()
        .route(BASE_PATH, any(off))
        .route(&format!("{BASE_PATH}/"), any(off))
        .route(&format!("{BASE_PATH}/{{*rest}}"), any(off))
}

// ---------------------------------------------------------------------------
// Routing
// ---------------------------------------------------------------------------

enum Route {
    Service,
    Group([u8; 32]),
    Log([u8; 32]),
    Submit([u8; 32]),
    List([u8; 32]),
    View([u8; 32], [u8; 32]),
    Sign([u8; 32], [u8; 32]),
    Deliver([u8; 32]),
}

fn route(method: &Method, path: &str) -> Option<Route> {
    let rest = path.strip_prefix(BASE_PATH)?.strip_prefix('/')?;
    let parts: Vec<&str> = rest.split('/').collect();
    let get = method == Method::GET;
    let post = method == Method::POST;
    let id = wire::bytes32_from_path;
    Some(match parts.as_slice() {
        ["service"] if get => Route::Service,
        ["groups", x] if get => Route::Group(id(x)?),
        ["groups", x, "log"] if get => Route::Log(id(x)?),
        ["groups", x, "proposals"] if post => Route::Submit(id(x)?),
        ["groups", x, "proposals"] if get => Route::List(id(x)?),
        ["groups", x, "proposals", e] if get => Route::View(id(x)?, id(e)?),
        ["groups", x, "proposals", e, "signatures"] if post => Route::Sign(id(x)?, id(e)?),
        ["groups", x, "entries"] if post => Route::Deliver(id(x)?),
        _ => return None,
    })
}

async fn serve(State(registrar): State<Registrar>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let Some(route) = route(&parts.method, parts.uri.path()) else {
        return Refusal::new(ErrorName::Malformed).into_response();
    };
    let answer = match route {
        Route::Service => Ok(registrar.service()),
        Route::Group(xid) => registrar.group(&xid).await,
        Route::Log(xid) => registrar.log(&xid).await,
        Route::List(xid) => registrar.list(&xid).await,
        Route::View(xid, entry) => registrar.view(&xid, &entry).await,
        Route::Submit(xid) => match wire::read_body(body).await {
            Ok(body) => registrar.submit(&xid, &body).await,
            Err(refusal) => Err(refusal),
        },
        Route::Sign(xid, entry) => match wire::read_body(body).await {
            Ok(body) => registrar.sign(&xid, &entry, &body).await,
            Err(refusal) => Err(refusal),
        },
        Route::Deliver(xid) => match wire::read_body(body).await {
            Ok(body) => registrar.deliver(&xid, &body).await,
            Err(refusal) => Err(refusal),
        },
    };
    answer.unwrap_or_else(IntoResponse::into_response)
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

type Answer = Result<Response, Refusal>;

impl From<sqlx::Error> for Refusal {
    fn from(error: sqlx::Error) -> Refusal {
        tracing::error!(%error, "group registrar: database error");
        Refusal::new(ErrorName::Unavailable)
    }
}

/// A stored row that is not what this registrar wrote. Writes for the group
/// stop; it is logged.
fn corrupt(xid: &[u8; 32], what: &'static str) -> Refusal {
    tracing::error!(
        xid = %wire::bytes32_to_path(xid),
        what,
        "group registrar: stored rows do not check; refusing writes for this group"
    );
    Refusal::new(ErrorName::Unavailable)
}

fn ok(status: StatusCode, body: &CBOR) -> Response {
    wire::cbor_response(status, body)
}

/// A `u64` as a `bigint` column holds it: saturated at `i64::MAX`. Used
/// only to filter and count; what a response carries is read from the entry.
fn saturate(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn unsaturate(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

fn hash32(bytes: &[u8]) -> Option<[u8; 32]> {
    bytes.try_into().ok()
}

fn tip_of(row: Option<(i64, Vec<u8>)>) -> Option<Tip> {
    let (seq, hash) = row?;
    Some(Tip {
        seq: unsaturate(seq),
        entry: hash32(&hash)?,
    })
}

fn rejected(r: Rejected) -> Refusal {
    Refusal::new(ErrorName::EntryRejected)
        .reason(r.reason.name())
        .seq(r.seq)
}

/// The four reasons that mean an entry fails only for want of signatures
/// (profile section 3): it is open.
fn wants_signatures(reason: Reason) -> bool {
    matches!(
        reason,
        Reason::RuleNotMet
            | Reason::GuardNotMet
            | Reason::AcceptanceMemberUnsigned
            | Reason::AcceptanceKeyUnsigned
    )
}

/// The verifier's check of one entry: against the state at its parent, or
/// with no state for a founding entry.
fn check(
    xid: &[u8; 32],
    prior: Option<&Applied>,
    op: &[u8],
    keys: &[Key],
) -> Result<Checked, Rejected> {
    match prior {
        None => check_founding(xid, op, keys).map(Checked::Applied),
        Some(p) => check_entry(xid, &p.state, p.entry_hash(), op, keys),
    }
}

/// What the proposal routes make of the check (profile section 3).
enum Standing {
    Approved,
    Open,
}

/// The entry is open or approved, or the request is refused. An entry the
/// verifier cannot read is `unreadable` here too, though the proposal route
/// has already asked `why_unreadable` first.
fn open_or_approved(
    xid: &[u8; 32],
    prior: Option<&Applied>,
    op: &[u8],
    keys: &[Key],
) -> Result<Standing, Refusal> {
    match check(xid, prior, op, keys) {
        Ok(Checked::Applied(_)) => Ok(Standing::Approved),
        Ok(Checked::Unreadable(_)) => Err(Refusal::new(ErrorName::Unreadable)),
        Err(r) if wants_signatures(r.reason) => Ok(Standing::Open),
        Err(r) => Err(rejected(r)),
    }
}

/// Read the supplied keys, now that the check is reached. An element that
/// is not a `Key` is a fault of the entry (group standard §13). As the
/// verifier does for a bundle, a fault the entry has before its signatures
/// are looked at answers first: the entry is checked with no keys, and its
/// own reason is the answer unless that is only the key count.
fn read_keys(
    xid: &[u8; 32],
    prior: Option<&Applied>,
    op: &[u8],
    raw: &[Vec<u8>],
) -> Result<Vec<Key>, Refusal> {
    let element = match raw
        .iter()
        .map(|k| Key::decode(k))
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(keys) => return Ok(keys),
        Err(reason) => reason,
    };
    match check(xid, prior, op, &[]) {
        Err(r) if r.reason != Reason::SignatureKeyCount => Err(rejected(r)),
        _ => Err(rejected(Rejected {
            seq: prior.map_or(0, |p| p.seq.saturating_add(1)),
            reason: element,
        })),
    }
}

/// `exp` of an entry, read from its body: the unsigned integer at key
/// `exp`. A founding entry has none. The verifier hands `exp` back only on
/// an approved entry, and an open one has passed the shape rules, so this
/// reads a value the verifier has already accepted.
fn body_exp(entry: &Entry) -> Option<u64> {
    let body = wire::decode(&entry.body, wire::MAX_BODY_DEPTH)?;
    let map = body.as_map()?;
    map.iter()
        .find(|(k, _)| k.as_text() == Some("exp"))
        .and_then(|(_, v)| wire::as_unsigned(v))
}

/// The dCBOR array of keys, as the `keys` column and a view hold it.
fn keys_bytes(keys: &[Key]) -> Vec<u8> {
    CBOR::from(keys.iter().map(Key::to_cbor).collect::<Vec<_>>()).to_cbor_data()
}

/// A signed entry from its content and its signatures, in wire order:
/// ascending assertion digest (group standard §4.3), one key per signature
/// in the same order.
fn in_wire_order(entry_bytes: &[u8], mut signed: Vec<([u8; 64], Key)>) -> (Vec<u8>, Vec<Key>) {
    signed.sort_by_key(|(sig, _)| entry::assertion_digest(sig));
    let signatures: Vec<[u8; 64]> = signed.iter().map(|(sig, _)| *sig).collect();
    let keys = signed.into_iter().map(|(_, key)| key).collect();
    (entry::signed_entry_bytes(entry_bytes, &signatures), keys)
}

// ---------------------------------------------------------------------------
// The served chain, replayed
// ---------------------------------------------------------------------------

/// The served chain as the verifier replays it from the founding entry: the
/// state and entry hash at every sequence.
struct Chain {
    steps: Vec<Applied>,
}

impl Chain {
    fn last(&self) -> Option<&Applied> {
        self.steps.last()
    }

    fn at(&self, entry_hash: &[u8; 32]) -> Option<&Applied> {
        self.steps.iter().find(|s| s.entry_hash() == entry_hash)
    }

    fn tip(&self) -> Option<Tip> {
        self.last().map(|s| Tip {
            seq: s.seq,
            entry: *s.entry_hash(),
        })
    }
}

/// Replay the served chain. If the stored chain does not replay, every
/// request that would store something for the group is refused
/// `unavailable`, and it is logged.
async fn replay_chain(conn: &mut PgConnection, xid: &[u8; 32]) -> Result<Chain, Refusal> {
    let rows = store::chain(conn, xid).await?;
    let mut settled = Vec::with_capacity(rows.len());
    for row in &rows {
        let raw = RawSettled::from_bytes(&row.settled).ok_or_else(|| corrupt(xid, "settled"))?;
        let keys = raw
            .keys
            .iter()
            .map(|k| Key::decode(k))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| corrupt(xid, "keys"))?;
        settled.push((raw.op, keys));
    }
    let presented: Vec<Presented<'_>> = settled
        .iter()
        .map(|(op, keys)| Presented { signed: op, keys })
        .collect();
    let replayed = replay(xid, &presented).map_err(|_| corrupt(xid, "replay"))?;
    let whole = replayed.unreadable.is_none()
        && replayed.steps.len() == rows.len()
        && replayed
            .steps
            .iter()
            .zip(&rows)
            .all(|(step, row)| step.entry_hash().as_slice() == row.entry_hash.as_slice());
    if !whole {
        return Err(corrupt(xid, "chain"));
    }
    Ok(Chain {
        steps: replayed.steps,
    })
}

// ---------------------------------------------------------------------------
// Views
// ---------------------------------------------------------------------------

/// The `settled` view of an entry the registrar holds as a settled readable
/// entry, made from that entry.
fn settled_view(xid: &[u8; 32], row: &store::EntryRow) -> Result<ProposalView, Refusal> {
    let raw = RawSettled::from_bytes(&row.settled).ok_or_else(|| corrupt(xid, "settled"))?;
    let entry = Entry::decode(&raw.op).map_err(|_| corrupt(xid, "entry"))?;
    Ok(ProposalView {
        entry: entry.entry_hash,
        seq: unsaturate(row.seq),
        exp: body_exp(&entry),
        keys: wire::raw_array(&raw.keys).to_cbor_data(),
        op: raw.op,
        status: Status::Settled,
    })
}

/// The status of a held proposal that is not settled: the first of
/// `superseded`, `expired`, and then `approved` or `open` (profile 5.6).
fn status_of(row: &store::ProposalRow, tip: Option<&Tip>, now: u64) -> Status {
    let superseded = row
        .parent
        .as_deref()
        .is_some_and(|parent| tip.is_none_or(|t| t.entry.as_slice() != parent));
    if superseded {
        Status::Superseded
    } else if row.exp.is_some_and(|exp| exp < saturate(now)) {
        Status::Expired
    } else if row.approved {
        Status::Approved
    } else {
        Status::Open
    }
}

fn proposal_view(
    xid: &[u8; 32],
    row: &store::ProposalRow,
    tip: Option<&Tip>,
    now: u64,
) -> Result<ProposalView, Refusal> {
    let entry = Entry::decode(&row.op).map_err(|_| corrupt(xid, "proposal"))?;
    Ok(ProposalView {
        entry: entry.entry_hash,
        seq: unsaturate(row.seq),
        exp: body_exp(&entry),
        op: row.op.clone(),
        keys: row.keys.clone(),
        status: status_of(row, tip, now),
    })
}

/// A held proposal's entry and its signatures with their keys.
type Signed = (Entry, Vec<([u8; 64], Key)>);

/// The stored signatures of a held proposal with their keys, in wire order.
fn stored_signatures(xid: &[u8; 32], row: &store::ProposalRow) -> Result<Signed, Refusal> {
    let entry = Entry::decode(&row.op).map_err(|_| corrupt(xid, "proposal"))?;
    let keys = wire::decode(&row.keys, wire::MAX_BODY_DEPTH)
        .and_then(|c| {
            c.as_array()?
                .iter()
                .map(|k| Key::from_cbor(k).ok())
                .collect::<Option<Vec<Key>>>()
        })
        .filter(|keys| keys.len() == entry.signatures.len())
        .ok_or_else(|| corrupt(xid, "proposal keys"))?;
    let signed = entry.signatures.iter().copied().zip(keys).collect();
    Ok((entry, signed))
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

/// A read sees one state of the group: one `REPEATABLE READ, READ ONLY`
/// transaction.
async fn read_tx(pool: &PgPool) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, Refusal> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

impl Registrar {
    /// `GET R/service`.
    fn service(&self) -> Response {
        let service = Service {
            roles: vec!["registrar"],
            keys: Vec::new(),
            witnesses: self.config.witnesses.clone(),
        };
        ok(StatusCode::OK, &service.to_cbor())
    }

    /// The list of profile 5.6: every proposal whose parent is the tip and
    /// whose status is `open` or `approved`, ordered by entry hash; for a
    /// group with no settled founding entry, its founding proposal.
    async fn listed(
        conn: &mut PgConnection,
        xid: &[u8; 32],
        tip: Option<&Tip>,
        now: u64,
    ) -> Result<Vec<store::ProposalRow>, Refusal> {
        let parent = tip.map(|t| t.entry.as_slice());
        Ok(store::live_proposals(conn, xid, parent, saturate(now)).await?)
    }

    /// `GET R/groups/{xid}` (profile 5.3).
    async fn group(&self, xid: &[u8; 32]) -> Answer {
        let now = self.now();
        let mut tx = read_tx(&self.pool).await?;
        if !store::holds(&mut tx, xid).await? {
            return Err(Refusal::new(ErrorName::UnknownGroup));
        }
        let tip = tip_of(store::tip(&mut tx, xid).await?);
        let parent = tip.as_ref().map(|t| t.entry.as_slice());
        let proposals = store::count_live_proposals(&mut tx, xid, parent, saturate(now)).await?;
        let mut m = Map::new();
        m.insert("xid", CBOR::to_byte_string(xid));
        if let Some(tip) = &tip {
            m.insert("tip", tip.to_cbor());
        }
        m.insert("proposals", unsaturate(proposals));
        Ok(ok(StatusCode::OK, &CBOR::from(m)))
    }

    /// `GET R/groups/{xid}/log` (profile 5.4): the served chain, every
    /// stored rival, and no head.
    async fn log(&self, xid: &[u8; 32]) -> Answer {
        let mut tx = read_tx(&self.pool).await?;
        if !store::holds(&mut tx, xid).await? {
            return Err(Refusal::new(ErrorName::UnknownGroup));
        }
        let chain = store::chain(&mut tx, xid).await?;
        if chain.is_empty() {
            return Err(Refusal::new(ErrorName::NotFounded));
        }
        let rivals = store::rivals(&mut tx, xid).await?;
        let items = |rows: &[store::EntryRow]| {
            rows.iter()
                .map(|row| wire::decode(&row.settled, wire::MAX_BODY_DEPTH))
                .collect::<Option<Vec<CBOR>>>()
                .ok_or_else(|| corrupt(xid, "settled"))
        };
        let mut m = Map::new();
        m.insert("v", 1u64);
        m.insert("entries", CBOR::from(items(&chain)?));
        if !rivals.is_empty() {
            m.insert("rival", CBOR::from(items(&rivals)?));
        }
        Ok(ok(StatusCode::OK, &CBOR::from(m)))
    }

    /// `GET R/groups/{xid}/proposals` (profile 5.6).
    async fn list(&self, xid: &[u8; 32]) -> Answer {
        let now = self.now();
        let mut tx = read_tx(&self.pool).await?;
        if !store::holds(&mut tx, xid).await? {
            return Err(Refusal::new(ErrorName::UnknownGroup));
        }
        let tip = tip_of(store::tip(&mut tx, xid).await?);
        let rows = Self::listed(&mut tx, xid, tip.as_ref(), now).await?;
        let views = rows
            .iter()
            .map(|row| proposal_view(xid, row, tip.as_ref(), now).map(|v| v.to_cbor()))
            .collect::<Result<Vec<CBOR>, Refusal>>()?;
        let mut m = Map::new();
        if let Some(tip) = &tip {
            m.insert("tip", tip.to_cbor());
        }
        m.insert("proposals", CBOR::from(views));
        Ok(ok(StatusCode::OK, &CBOR::from(m)))
    }

    /// `GET R/groups/{xid}/proposals/{entry}` (profile 5.6).
    async fn view(&self, xid: &[u8; 32], entry_hash: &[u8; 32]) -> Answer {
        let now = self.now();
        let mut tx = read_tx(&self.pool).await?;
        if let Some(row) = store::entry(&mut tx, xid, entry_hash).await?
            && !row.unreadable
        {
            return Ok(ok(StatusCode::OK, &settled_view(xid, &row)?.to_cbor()));
        }
        let Some(row) = store::proposal(&mut tx, xid, entry_hash).await? else {
            return Err(Refusal::new(ErrorName::UnknownProposal));
        };
        let tip = tip_of(store::tip(&mut tx, xid).await?);
        let view = proposal_view(xid, &row, tip.as_ref(), now)?;
        Ok(ok(StatusCode::OK, &view.to_cbor()))
    }

    /// `POST R/groups/{xid}/proposals` (profile 5.5), its six steps in
    /// order.
    async fn submit(&self, xid: &[u8; 32], body: &[u8]) -> Answer {
        let proposal = RawProposal::from_bytes(body).ok_or(Refusal::new(ErrorName::Malformed))?;

        // 1. Decode, with the founding XID check.
        let entry = Entry::decode(&proposal.op)
            .map_err(|reason| Refusal::new(ErrorName::EntryRejected).reason(reason.name()))?;
        let founding = entry.parent.is_none();
        if founding && entry::xid(&entry.entry_bytes) != *xid {
            return Err(Refusal::new(ErrorName::EntryRejected).reason(Reason::XidMismatch.name()));
        }
        // The clock is read once, for `exp` and for `stored_at`. It is never
        // read to judge a founding proposal's age.
        let now = self.now();

        let mut tx = self.pool.begin().await?;
        store::lock_group(&mut tx, xid).await?;

        // 2. An entry that is already settled.
        if let Some(row) = store::entry(&mut tx, xid, &entry.entry_hash).await?
            && !row.unreadable
        {
            return Ok(ok(StatusCode::OK, &settled_view(xid, &row)?.to_cbor()));
        }

        // 3. The parent.
        let tip = tip_of(store::tip(&mut tx, xid).await?);
        if let Some(parent) = &entry.parent {
            let Some(tip) = &tip else {
                let name = if store::holds(&mut tx, xid).await? {
                    ErrorName::NotFounded
                } else {
                    ErrorName::UnknownGroup
                };
                return Err(Refusal::new(name));
            };
            if tip.entry != *parent {
                return Err(Refusal::new(ErrorName::ParentNotTip).tip(Some(*tip)));
            }
        }

        // 4. The check. Unreadable is decided first, whatever else is wrong
        // with the entry, before any key element is read.
        if why_unreadable(&entry).is_some() {
            return Err(Refusal::new(ErrorName::Unreadable));
        }
        let chain = if founding {
            Chain { steps: Vec::new() }
        } else {
            replay_chain(&mut tx, xid).await?
        };
        let prior = chain.last();
        let keys = read_keys(xid, prior, &proposal.op, &proposal.keys)?;
        let standing = open_or_approved(xid, prior, &proposal.op, &keys)?;

        // 5. Expiry. A founding entry has no `exp`.
        let exp = body_exp(&entry);
        if exp.is_some_and(|exp| exp < now) {
            return Err(Refusal::new(ErrorName::Expired));
        }

        // 6. Store or merge.
        let held = store::proposal(&mut tx, xid, &entry.entry_hash).await?;
        let status = match held {
            None => {
                if founding {
                    // Admission to the founding pool is one at a time over
                    // all groups: the pool's turn, after this group's turn.
                    store::lock_pool(&mut tx).await?;
                    if store::count_founding(&mut tx).await? >= MAX_FOUNDING_PROPOSALS {
                        return Err(Refusal::new(ErrorName::Limit));
                    }
                } else {
                    let parent = tip.as_ref().map(|t| t.entry.as_slice());
                    let live =
                        store::count_live_proposals(&mut tx, xid, parent, saturate(now)).await?;
                    if live >= MAX_LIVE_PROPOSALS {
                        return Err(Refusal::new(ErrorName::Limit));
                    }
                }
                let keys = keys_bytes(&keys);
                store::insert_proposal(
                    &mut tx,
                    store::NewProposal {
                        xid,
                        entry_hash: &entry.entry_hash,
                        seq: saturate(prior.map_or(0, |p| p.seq.saturating_add(1))),
                        parent: entry.parent.as_ref(),
                        op: &proposal.op,
                        keys: &keys,
                        approved: matches!(standing, Standing::Approved),
                        exp: exp.map(saturate),
                        stored_at: saturate(now),
                    },
                )
                .await?;
                StatusCode::CREATED
            }
            Some(row) => {
                let (stored_entry, mut signed) = stored_signatures(xid, &row)?;
                let before = signed.len();
                for (sig, key) in entry.signatures.iter().zip(&keys) {
                    match signed.iter().find(|(_, k)| k == key) {
                        Some((have, _)) if have == sig => {}
                        Some(_) => return Err(Refusal::new(ErrorName::KeySigned)),
                        None => signed.push((*sig, key.clone())),
                    }
                }
                if signed.len() != before {
                    let (op, keys) = in_wire_order(&stored_entry.entry_bytes, signed);
                    let standing = open_or_approved(xid, prior, &op, &keys)?;
                    let keys = keys_bytes(&keys);
                    store::update_proposal(
                        &mut tx,
                        xid,
                        &entry.entry_hash,
                        &op,
                        &keys,
                        matches!(standing, Standing::Approved),
                    )
                    .await?;
                }
                StatusCode::OK
            }
        };
        let row = store::proposal(&mut tx, xid, &entry.entry_hash)
            .await?
            .ok_or_else(|| corrupt(xid, "proposal"))?;
        let view = proposal_view(xid, &row, tip.as_ref(), now)?;
        tx.commit().await?;
        Ok(ok(status, &view.to_cbor()))
    }

    /// `POST R/groups/{xid}/proposals/{entry}/signatures` (profile 5.7), its
    /// eight steps in order.
    async fn sign(&self, xid: &[u8; 32], entry_hash: &[u8; 32], body: &[u8]) -> Answer {
        let signature = RawSignature::from_bytes(body).ok_or(Refusal::new(ErrorName::Malformed))?;
        let now = self.now();

        let mut tx = self.pool.begin().await?;
        store::lock_group(&mut tx, xid).await?;

        // 1. An entry that is already settled.
        if let Some(row) = store::entry(&mut tx, xid, entry_hash).await?
            && !row.unreadable
        {
            return Ok(ok(StatusCode::OK, &settled_view(xid, &row)?.to_cbor()));
        }
        // 2. The proposal.
        let Some(row) = store::proposal(&mut tx, xid, entry_hash).await? else {
            return Err(Refusal::new(ErrorName::UnknownProposal));
        };
        // 3. The parent, and 4. expiry.
        let tip = tip_of(store::tip(&mut tx, xid).await?);
        match status_of(&row, tip.as_ref(), now) {
            Status::Superseded => return Err(Refusal::new(ErrorName::ParentNotTip).tip(tip)),
            Status::Expired => return Err(Refusal::new(ErrorName::Expired)),
            _ => {}
        }
        // 5. A signature it already has. The raw key is compared by its
        // encoding: a stored key is a valid `Key` in its one encoding, so an
        // element that is not a valid `Key` matches none.
        let (entry, mut signed) = stored_signatures(xid, &row)?;
        if let Some((have, _)) = signed.iter().find(|(_, k)| k.encoded() == signature.key) {
            if *have != signature.sig {
                return Err(Refusal::new(ErrorName::KeySigned));
            }
            let view = proposal_view(xid, &row, tip.as_ref(), now)?;
            return Ok(ok(StatusCode::OK, &view.to_cbor()));
        }
        // 6. The signature: it verifies under `key` over `sign_digest`, and
        // `key` is a candidate key of the entry.
        let seq = unsaturate(row.seq);
        let new_key =
            Key::decode(&signature.key).map_err(|reason| rejected(Rejected { seq, reason }))?;
        let verifies = new_key
            .v1()
            .is_ok_and(|vk| key::verify_strict(&vk, &entry.sign_digest, &signature.sig));
        if !verifies {
            return Err(rejected(Rejected {
                seq,
                reason: Reason::SignatureInvalid,
            }));
        }
        let chain = if entry.parent.is_none() {
            Chain { steps: Vec::new() }
        } else {
            replay_chain(&mut tx, xid).await?
        };
        let prior = chain.last();
        // The candidate probe: the stored content with only the new
        // signature attached. It is never longer than the stored entry, so
        // no fault of the entry with every signature can answer for it. The
        // verifier tests attribution before it tests that the proposer
        // signed, so `signature-unattributable`, and only that, says the key
        // is not a candidate.
        let probe = entry::signed_entry_bytes(&entry.entry_bytes, &[signature.sig]);
        if let Err(r) = check(xid, prior, &probe, std::slice::from_ref(&new_key))
            && r.reason == Reason::SignatureUnattributable
        {
            return Err(rejected(r));
        }
        // 7. The check of the entry with the signature added.
        signed.push((signature.sig, new_key));
        let (op, keys) = in_wire_order(&entry.entry_bytes, signed);
        let standing = open_or_approved(xid, prior, &op, &keys)?;
        // 8. Store.
        let keys = keys_bytes(&keys);
        store::update_proposal(
            &mut tx,
            xid,
            entry_hash,
            &op,
            &keys,
            matches!(standing, Standing::Approved),
        )
        .await?;
        let row = store::proposal(&mut tx, xid, entry_hash)
            .await?
            .ok_or_else(|| corrupt(xid, "proposal"))?;
        let view = proposal_view(xid, &row, tip.as_ref(), now)?;
        tx.commit().await?;
        Ok(ok(StatusCode::OK, &view.to_cbor()))
    }

    /// `POST R/groups/{xid}/entries` (profile 5.8), its five steps in order.
    /// No clock is read: a receipt's time is compared with the entry's `exp`
    /// only, by the verifier.
    async fn deliver(&self, xid: &[u8; 32], body: &[u8]) -> Answer {
        let settled = RawSettled::from_bytes(body).ok_or(Refusal::new(ErrorName::Malformed))?;

        // 1. Decode, with the founding XID check.
        let entry = Entry::decode(&settled.op)
            .map_err(|reason| Refusal::new(ErrorName::EntryRejected).reason(reason.name()))?;
        if entry.parent.is_none() && entry::xid(&entry.entry_bytes) != *xid {
            return Err(Refusal::new(ErrorName::EntryRejected).reason(Reason::XidMismatch.name()));
        }

        let mut tx = self.pool.begin().await?;
        store::lock_group(&mut tx, xid).await?;

        // 2. An entry the registrar already holds, in the chain or as a
        // rival. Nothing of the request is checked or merged.
        if store::entry(&mut tx, xid, &entry.entry_hash)
            .await?
            .is_some()
        {
            let tip = tip_of(store::tip(&mut tx, xid).await?);
            let placed = Placed {
                tip,
                placed: PlacedAs::Known,
            };
            return Ok(ok(StatusCode::OK, &placed.to_cbor()));
        }

        // 3. The parent is an entry of the served chain.
        let chain = replay_chain(&mut tx, xid).await?;
        let prior = match &entry.parent {
            None => None,
            Some(parent) => match chain.at(parent) {
                Some(prior) => Some(prior),
                None => return Err(Refusal::new(ErrorName::ParentUnknown).tip(chain.tip())),
            },
        };

        // 4. The check: a settled entry, or a checked unreadable entry.
        let keys = read_keys(xid, prior, &settled.op, &settled.keys)?;
        let checked = check(xid, prior, &settled.op, &keys).map_err(rejected)?;
        let (seq, unreadable) = match &checked {
            Checked::Applied(applied) => {
                settle::settles(xid, prior.map(|p| &p.state), applied, &settled.receipt)
                    .map_err(|fault| Refusal::new(ErrorName::NotSettled).reason(fault.name()))?;
                (applied.seq, false)
            }
            Checked::Unreadable(u) => {
                // §15 check 4, the verifier's own test: a receipt by the
                // witness of the state before the entry.
                if !established(xid, prior, u, &settled.receipt) {
                    return Err(rejected(Rejected {
                        seq: u.seq,
                        reason: Reason::UnreadableUnsettled,
                    }));
                }
                (u.seq, true)
            }
        };

        // 5. Place it: the chain at sequence 0, the new tip, or a rival.
        let extends = !unreadable
            && match (&entry.parent, chain.tip()) {
                (None, None) => true,
                (Some(parent), Some(tip)) => tip.entry == *parent,
                _ => false,
            };
        let stored = settled.to_cbor().to_cbor_data();
        store::insert_entry(
            &mut tx,
            store::NewEntry {
                xid,
                entry_hash: &entry.entry_hash,
                seq: saturate(seq),
                parent: entry.parent.as_ref(),
                in_chain: extends,
                unreadable,
                settled: &stored,
            },
        )
        .await?;
        let tip = if extends {
            if entry.parent.is_none() {
                // The one deletion a request makes: a settled founding
                // delivery removes its XID's founding proposal, in this write.
                store::delete_founding(&mut tx, xid).await?;
            }
            Some(Tip {
                seq,
                entry: entry.entry_hash,
            })
        } else {
            chain.tip()
        };
        tx.commit().await?;
        let placed = Placed {
            tip,
            placed: if extends {
                PlacedAs::Chain
            } else {
                PlacedAs::Rival
            },
        };
        Ok(ok(StatusCode::CREATED, &placed.to_cbor()))
    }
}

/// §15 check 4: a receipt by the witness of the state before the entry,
/// over its sequence and entry hash.
fn established(
    xid: &[u8; 32],
    prior: Option<&Applied>,
    u: &UnreadableEntry,
    receipt: &Receipt,
) -> bool {
    prior.is_some_and(|p| {
        receipt.by == By::Witness
            && settle::receipt_verifies(
                &p.state.policy.witness,
                xid,
                u.seq,
                &u.entry.entry_hash,
                receipt,
            )
    })
}
