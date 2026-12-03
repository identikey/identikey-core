//! Consent-gated group approval with a C2 managed operational key
//! (openspec managed-custody, change `add-managed-group-approval`).
//!
//! The OP signs one thing here: the `sign_digest` of a group entry it
//! decoded itself. Nothing in this module takes bytes or a digest to sign.
//! The step names B1 to B10 and F1 to F12 are those of the change's design.
//!
//! `dcbor::CBOR` is not `Send`. Every function that touches CBOR is
//! synchronous and returns bytes and plain values, so nothing CBOR is held
//! across an `.await`.

use dcbor::prelude::*;
use identikey_auth::{ClassicalAlg, Signer};
use identikey_group::{
    Checked, Entry, Key, Reason, State, check_entry, check_founding, entry as group_entry,
    key as group_key,
    verify::{Input, Verdict, verify},
    why_unreadable,
};
use identikey_group_client::{flow, model, wire};
use rand::RngCore;
use sha2::{Digest, Sha256};
use sqlx::Row;
use uuid::Uuid;
use webauthn_rs::prelude::{PasskeyAuthentication, PublicKeyCredential, Webauthn};

use crate::consent::{ConsentResult, ProofKind};
use crate::managed_challenge::{ManagedKeyring, operational_ed25519_public, verifier_commitment};
use crate::rung::AccessLevel;
use crate::store::{ConsentAppend, KeysStore, append_consent_tx, decode_document};
use crate::xid::Xid;

/// The most bundle bytes an attempt keeps.
pub const GROUP_APPROVAL_BUNDLE_CAP: usize = 262_144;
/// The most attempts of one account that are unfinished and unexpired at
/// one moment. This is not a rate limit.
pub const GROUP_APPROVAL_MAX_LIVE: i64 = 8;
/// An attempt lapses this long after it began, or when its entry does.
pub const GROUP_APPROVAL_TTL: u64 = 300;
/// Prune removes attempts whose `exp` is at least this far past.
pub const GROUP_APPROVAL_PRUNE_AFTER: u64 = 86_400;

const CONSENT_DOMAIN: &[u8] = b"identikey-group-approval-consent-v1\n";
const ACTION: &str = "group_approval";
const DEV_CEREMONY: &str = "group_approval_dev";
const DEV_REFUSED_CEREMONY: &str = "group_approval_dev_refused";
/// A reading device for a bare entry: the verifier's decoder reads only
/// signed entries. It is not a signature and never leaves this module.
const PLACEHOLDER: [u8; 64] = [0; 64];

/// The proof of consent an attempt was begun for. Fixed at begin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupApprovalProof {
    A3,
    Dev,
}

impl GroupApprovalProof {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A3 => "a3",
            Self::Dev => "dev",
        }
    }

    const fn byte(self) -> u8 {
        match self {
            Self::A3 => 0x01,
            Self::Dev => 0x02,
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "a3" => Some(Self::A3),
            "dev" => Some(Self::Dev),
            _ => None,
        }
    }
}

/// How a refusal is answered over HTTP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupApprovalStatus {
    Refused,
    NotFound,
    Ended,
    Internal,
}

/// A refusal of the ceremony: a fixed name, and the verifier's reason when
/// it gave one.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{name}")]
pub struct GroupApprovalError {
    pub status: GroupApprovalStatus,
    pub name: &'static str,
    pub reason: Option<String>,
}

impl GroupApprovalError {
    const fn refused(name: &'static str) -> Self {
        Self {
            status: GroupApprovalStatus::Refused,
            name,
            reason: None,
        }
    }

    fn because(name: &'static str, reason: impl Into<String>) -> Self {
        Self {
            status: GroupApprovalStatus::Refused,
            name,
            reason: Some(reason.into()),
        }
    }

    fn rejected(reason: Reason) -> Self {
        Self::because("entry-rejected", reason.name())
    }

    const fn unknown() -> Self {
        Self {
            status: GroupApprovalStatus::NotFound,
            name: "unknown-attempt",
            reason: None,
        }
    }

    const fn internal(name: &'static str) -> Self {
        Self {
            status: GroupApprovalStatus::Internal,
            name,
            reason: None,
        }
    }
}

impl From<sqlx::Error> for GroupApprovalError {
    fn from(error: sqlx::Error) -> Self {
        tracing::error!(%error, "group approval: store");
        Self::internal("store")
    }
}

type Result<T> = std::result::Result<T, GroupApprovalError>;

/// Whether the account's key signs as the entry's proposer or as an approver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupApprovalRole {
    Proposer,
    Approver,
}

impl GroupApprovalRole {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proposer => "proposer",
            Self::Approver => "approver",
        }
    }
}

/// What begin is given. `now` is the one clock read of the request.
pub struct BeginGroupApproval<'a> {
    pub xid: Xid,
    pub group: [u8; 32],
    /// A profile `Proposal`, for an entry that carries a signature.
    pub proposal: Option<&'a [u8]>,
    /// The bare entry bytes of §4.1, for an entry nobody has signed.
    pub entry: Option<&'a [u8]>,
    /// The group's `LogBundle`; absent for a founding entry.
    pub bundle: Option<&'a [u8]>,
    pub verifier_commitment: [u8; 32],
    pub proof: GroupApprovalProof,
    /// `IDENTIKEY_DEV_LOGIN` is exactly `1`.
    pub dev_enabled: bool,
    pub now: u64,
}

/// Starts a passkey assertion whose challenge is the given consent digest,
/// and returns the request options and the serialized verifier state.
pub type StartAssertion<'a> = &'a (
        dyn Fn(&[u8; 32]) -> std::result::Result<(serde_json::Value, Vec<u8>), String> + Send + Sync
    );

/// What begin answers.
#[derive(Clone, Debug)]
pub struct BegunGroupApproval {
    pub request_id: Uuid,
    pub proof: GroupApprovalProof,
    pub consent_digest: [u8; 32],
    pub exp: u64,
    pub entry_hash: [u8; 32],
    pub sign_digest: [u8; 32],
    pub key: [u8; 32],
    pub role: GroupApprovalRole,
    pub options: Option<serde_json::Value>,
}

/// The proof presented at finish.
pub enum GroupApprovalFinish<'a> {
    A3 {
        webauthn: &'a Webauthn,
        credential: &'a PublicKeyCredential,
    },
    Dev {
        consent_digest: &'a [u8],
    },
}

impl GroupApprovalFinish<'_> {
    const fn kind(&self) -> GroupApprovalProof {
        match self {
            Self::A3 { .. } => GroupApprovalProof::A3,
            Self::Dev { .. } => GroupApprovalProof::Dev,
        }
    }
}

/// What retrieve answers to the caller that began.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RetrievedGroupApproval {
    Pending,
    Expired,
    Failed {
        reason: String,
    },
    Signed {
        key: [u8; 32],
        sig: [u8; 64],
        /// The profile `Signature`, CBOR.
        signature: Vec<u8>,
        /// The profile `Proposal` with the signature in wire order, CBOR.
        proposal: Vec<u8>,
    },
}

/// Where an attempt stands when its page is rendered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GroupApprovalStanding {
    Pending,
    Expired,
    Signed,
    Failed(String),
}

/// What the hosted page shows. Built from the stored row alone.
#[derive(Clone, Debug)]
pub struct GroupApprovalPage {
    pub request_id: Uuid,
    pub xid: Xid,
    pub group: [u8; 32],
    pub entry_hash: [u8; 32],
    pub kind: String,
    pub seq: u64,
    pub key: [u8; 32],
    pub role: GroupApprovalRole,
    pub proof: GroupApprovalProof,
    pub entry_exp: Option<u64>,
    pub exp: u64,
    pub standing: GroupApprovalStanding,
    /// The changes in words. Empty unless the attempt is pending.
    pub changes: Vec<String>,
    /// The stored request options, for a pending `a3` attempt.
    pub options: Option<serde_json::Value>,
}

/// The consent transcript's digest: the WebAuthn challenge of an `a3`
/// attempt. Every field has a fixed width.
#[must_use]
#[allow(
    clippy::too_many_arguments,
    reason = "each transcript field is positional and covered by a pinned digest"
)]
pub fn group_approval_consent_digest(
    account: &[u8; 32],
    request_id: Uuid,
    group: &[u8; 32],
    entry_hash: &[u8; 32],
    sign_digest: &[u8; 32],
    key: &[u8; 32],
    nonce: &[u8; 32],
    iat: u64,
    exp: u64,
    proof: GroupApprovalProof,
    commitment: &[u8; 32],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(CONSENT_DOMAIN);
    hash.update(account);
    hash.update(request_id.as_bytes());
    hash.update(group);
    hash.update(entry_hash);
    hash.update(sign_digest);
    hash.update(key);
    hash.update(nonce);
    hash.update(iat.to_be_bytes());
    hash.update(exp.to_be_bytes());
    hash.update([proof.byte()]);
    hash.update(commitment);
    hash.finalize().into()
}

// ---------------------------------------------------------------------------
// Reading and checking an entry. Synchronous: CBOR never crosses an await.
// ---------------------------------------------------------------------------

/// An entry as begin was given it.
struct Read {
    entry: Entry,
    /// The signed entry, or the bare entry bytes.
    op: Vec<u8>,
    op_signed: bool,
    /// One key per signature of `op`.
    keys: Vec<Key>,
}

/// The state at the end of the supplied chain.
struct Prior {
    state: State,
    entry_hash: [u8; 32],
}

/// What begin stores and answers, as plain values.
struct Plan {
    entry_hash: [u8; 32],
    sign_digest: [u8; 32],
    kind: String,
    seq: u64,
    op: Vec<u8>,
    op_signed: bool,
    keys: Vec<u8>,
    entry_exp: Option<u64>,
    role: GroupApprovalRole,
}

fn wrapped(bare: &[u8]) -> Vec<u8> {
    group_entry::signed_entry_bytes(bare, &[PLACEHOLDER])
}

/// Decode a bare entry through the placeholder wrapper and drop the
/// placeholder. The decoder's last check is that the bytes are exactly the
/// encoding of what it read, so the decoded entry bytes are those given.
fn decode_bare(bare: &[u8]) -> std::result::Result<Entry, Reason> {
    let mut entry = Entry::decode(&wrapped(bare))?;
    entry.signatures.clear();
    Ok(entry)
}

fn keys_to_bytes(keys: &[Key]) -> Vec<u8> {
    CBOR::from(keys.iter().map(Key::to_cbor).collect::<Vec<_>>()).to_cbor_data()
}

fn keys_from_bytes(bytes: &[u8]) -> Option<Vec<Key>> {
    let cbor = CBOR::try_from_data(bytes).ok()?;
    let CBORCase::Array(items) = cbor.as_case() else {
        return None;
    };
    items.iter().map(|k| Key::from_cbor(k).ok()).collect()
}

/// B4: decode, and refuse what the OP cannot read.
fn read(proposal: Option<&[u8]>, entry: Option<&[u8]>) -> Result<Read> {
    let read = match (proposal, entry) {
        (Some(bytes), None) => {
            let p = wire::Proposal::from_bytes(bytes)
                .map_err(|_| GroupApprovalError::refused("malformed"))?;
            let entry = Entry::decode(&p.op).map_err(GroupApprovalError::rejected)?;
            Read {
                entry,
                op: p.op,
                op_signed: true,
                keys: p.keys,
            }
        }
        (None, Some(bytes)) => Read {
            entry: decode_bare(bytes).map_err(GroupApprovalError::rejected)?,
            op: bytes.to_vec(),
            op_signed: false,
            keys: Vec::new(),
        },
        _ => return Err(GroupApprovalError::refused("malformed")),
    };
    if read.entry.known_kind().is_none() || why_unreadable(&read.entry).is_some() {
        return Err(GroupApprovalError::refused("entry-unreadable"));
    }
    Ok(read)
}

fn is_founding(entry: &Entry) -> bool {
    entry.known_kind() == Some(identikey_group::Kind::Found)
}

/// B5 for an entry after the founding one: the supplied chain verifies.
fn accept_chain(group: &[u8; 32], bundle: &[u8], now: u64) -> Result<Prior> {
    if bundle.len() > GROUP_APPROVAL_BUNDLE_CAP {
        return Err(GroupApprovalError::refused("bundle-too-large"));
    }
    let outcome = verify(&Input {
        xid: *group,
        bundle,
        stored: None,
        now,
        nonce: None,
        grant: None,
        cap: Some(GROUP_APPROVAL_BUNDLE_CAP as u64),
    });
    match outcome.verdict {
        Verdict::Accept(a) => Ok(Prior {
            state: a.state,
            entry_hash: a.entry_hash,
        }),
        Verdict::Reject(r) => Err(GroupApprovalError::because(
            "chain-rejected",
            format!("reject: {}", r.reason.name()),
        )),
        other => Err(GroupApprovalError::because("chain-rejected", other.name())),
    }
}

/// The verifier's check of a signed entry against the state before it.
fn verifier_check(
    group: &[u8; 32],
    prior: Option<&Prior>,
    signed: &[u8],
    keys: &[Key],
) -> std::result::Result<Checked, Reason> {
    match prior {
        None => check_founding(group, signed, keys).map(Checked::Applied),
        Some(p) => check_entry(group, &p.state, &p.entry_hash, signed, keys),
    }
    .map_err(|r| r.reason)
}

/// Profile section 3: the four reasons that mean only signatures are wanted.
fn is_open(reason: Reason) -> bool {
    matches!(
        reason,
        Reason::RuleNotMet
            | Reason::GuardNotMet
            | Reason::AcceptanceMemberUnsigned
            | Reason::AcceptanceKeyUnsigned
    )
}

/// The body read, the state it leads to, and the fields every kind has.
struct Outline {
    body: model::Body,
    next: State,
    entry_exp: Option<u64>,
    seq: u64,
}

/// B6: read the body and compute what the entry does.
fn outline(group: &[u8; 32], entry: &Entry, prior: Option<&Prior>) -> Result<Outline> {
    let body = model::read_body(entry).map_err(|_| GroupApprovalError::refused("body-unread"))?;
    let (named, stated) = match &body {
        model::Body::Found(b) => (None, b.state),
        model::Body::Roster(b) => (Some((b.group, b.seq)), b.state),
        model::Body::Policy(b) => (Some((b.group, b.seq)), b.state),
        model::Body::Delegate(b) | model::Body::Revoke(b) => (Some((b.group, b.seq)), b.state),
    };
    let seq = match (named, prior) {
        (None, None) => 0,
        (Some((body_group, body_seq)), Some(p)) => {
            if body_group != *group {
                return Err(GroupApprovalError::rejected(Reason::GroupMismatch));
            }
            let next_seq = p
                .state
                .seq
                .checked_add(1)
                .ok_or_else(|| GroupApprovalError::rejected(Reason::SeqMismatch))?;
            if body_seq != next_seq {
                return Err(GroupApprovalError::rejected(Reason::SeqMismatch));
            }
            next_seq
        }
        _ => return Err(GroupApprovalError::refused("body-unread")),
    };
    let next = model::next_state(prior.map(|p| &p.state), &body)
        .ok_or_else(|| GroupApprovalError::refused("body-unread"))?;
    if next.digest() != stated {
        return Err(GroupApprovalError::refused("state-mismatch"));
    }
    Ok(Outline {
        entry_exp: body.exp(),
        body,
        next,
        seq,
    })
}

/// B4 to B9, in order.
fn inspect(
    group: &[u8; 32],
    account: &[u8; 32],
    k: &[u8; 32],
    proposal: Option<&[u8]>,
    entry: Option<&[u8]>,
    bundle: Option<&[u8]>,
    now: u64,
) -> Result<Plan> {
    // B4.
    let read = read(proposal, entry)?;
    // B5.
    let prior = if is_founding(&read.entry) {
        if bundle.is_some() {
            return Err(GroupApprovalError::refused("bundle-unexpected"));
        }
        if group_entry::xid(&read.entry.entry_bytes) != *group {
            return Err(GroupApprovalError::rejected(Reason::XidMismatch));
        }
        None
    } else {
        let bundle = bundle.ok_or(GroupApprovalError::refused("bundle-required"))?;
        let prior = accept_chain(group, bundle, now)?;
        if read.entry.parent != Some(prior.entry_hash) {
            return Err(GroupApprovalError::refused("parent-not-chain-end"));
        }
        Some(prior)
    };
    // B6.
    let outline = outline(group, &read.entry, prior.as_ref())?;
    // B7.
    if outline.entry_exp.is_some_and(|exp| exp <= now) {
        return Err(GroupApprovalError::refused("expired"));
    }
    // B8.
    let key = Key::Ed25519(*k);
    let old_seat = prior.as_ref().and_then(|p| p.state.member_of(&key));
    let seat = match old_seat {
        Some(member) => member,
        None => outline
            .next
            .member_of(&key)
            .ok_or(GroupApprovalError::refused("key-not-candidate"))?,
    };
    if seat.xid != *account {
        return Err(GroupApprovalError::refused("seat-not-account"));
    }
    if read.keys.contains(&key) {
        return Err(GroupApprovalError::refused("already-signed"));
    }
    // B9.
    let proposes = read.entry.actor == *k;
    if read.op_signed {
        match verifier_check(group, prior.as_ref(), &read.op, &read.keys) {
            Ok(Checked::Applied(_)) => {
                return Err(GroupApprovalError::refused("already-approved"));
            }
            Ok(Checked::Unreadable(_)) => {
                return Err(GroupApprovalError::refused("entry-unreadable"));
            }
            Err(reason) if is_open(reason) => {}
            Err(Reason::ActorNotSigner) if proposes => {}
            Err(reason) => return Err(GroupApprovalError::rejected(reason)),
        }
    } else {
        if !proposes {
            return Err(GroupApprovalError::refused("actor-not-key"));
        }
        // An added key signs its own acceptance and cannot propose. Every
        // key of a founding roster is a founding member.
        if prior.is_some() && old_seat.is_none() {
            return Err(GroupApprovalError::refused("actor-not-member"));
        }
        // The verifier's own faults of the entry before its signatures are
        // looked at: with no keys it stops at the count of keys against
        // signatures, which is the first thing its signature step tests.
        match verifier_check(group, prior.as_ref(), &wrapped(&read.op), &[]) {
            Err(Reason::SignatureKeyCount) => {}
            Err(reason) => return Err(GroupApprovalError::rejected(reason)),
            Ok(_) => return Err(GroupApprovalError::internal("probe")),
        }
    }
    Ok(Plan {
        entry_hash: read.entry.entry_hash,
        sign_digest: read.entry.sign_digest,
        kind: read.entry.kind.clone(),
        seq: outline.seq,
        keys: keys_to_bytes(&read.keys),
        op: read.op,
        op_signed: read.op_signed,
        entry_exp: outline.entry_exp,
        role: if proposes {
            GroupApprovalRole::Proposer
        } else {
            GroupApprovalRole::Approver
        },
    })
}

/// A stored attempt, as the routes read it.
struct Attempt {
    request_id: Uuid,
    xid: Xid,
    group: [u8; 32],
    entry_hash: [u8; 32],
    sign_digest: [u8; 32],
    key: [u8; 32],
    kind: String,
    seq: u64,
    op: Vec<u8>,
    op_signed: bool,
    keys: Vec<u8>,
    bundle: Option<Vec<u8>>,
    nonce: [u8; 32],
    iat: u64,
    exp: u64,
    proof: GroupApprovalProof,
    commitment: [u8; 32],
    consent_digest: [u8; 32],
    webauthn_state: Option<serde_json::Value>,
    webauthn_options: Option<serde_json::Value>,
    state: Option<String>,
    signature: Option<Vec<u8>>,
    reason: Option<String>,
}

/// The select of one attempt by id, as a literal; `$tail` is a lock clause.
macro_rules! attempt_select {
    ($tail:literal) => {
        concat!(
            "SELECT request_id, xid, group_xid, entry_hash, sign_digest, signing_key, kind, \
             seq, op, op_signed, keys, bundle, nonce, iat, exp, proof, verifier_commitment, \
             consent_digest, webauthn_state, webauthn_options, state, signature, reason \
             FROM group_approval_attempts WHERE request_id = $1",
            $tail
        )
    };
}

fn corrupt() -> GroupApprovalError {
    GroupApprovalError::internal("attempt-corrupt")
}

fn bytes32(row: &sqlx::postgres::PgRow, column: &str) -> Result<[u8; 32]> {
    row.try_get::<Vec<u8>, _>(column)?
        .try_into()
        .map_err(|_| corrupt())
}

fn unsigned(row: &sqlx::postgres::PgRow, column: &str) -> Result<u64> {
    u64::try_from(row.try_get::<i64, _>(column)?).map_err(|_| corrupt())
}

impl Attempt {
    fn from_row(row: &sqlx::postgres::PgRow) -> Result<Self> {
        Ok(Self {
            request_id: row.try_get("request_id")?,
            xid: Xid::try_from_slice(&row.try_get::<Vec<u8>, _>("xid")?).map_err(|_| corrupt())?,
            group: bytes32(row, "group_xid")?,
            entry_hash: bytes32(row, "entry_hash")?,
            sign_digest: bytes32(row, "sign_digest")?,
            key: bytes32(row, "signing_key")?,
            kind: row.try_get("kind")?,
            seq: unsigned(row, "seq")?,
            op: row.try_get("op")?,
            op_signed: row.try_get("op_signed")?,
            keys: row.try_get("keys")?,
            bundle: row.try_get("bundle")?,
            nonce: bytes32(row, "nonce")?,
            iat: unsigned(row, "iat")?,
            exp: unsigned(row, "exp")?,
            proof: GroupApprovalProof::parse(&row.try_get::<String, _>("proof")?)
                .ok_or_else(corrupt)?,
            commitment: bytes32(row, "verifier_commitment")?,
            consent_digest: bytes32(row, "consent_digest")?,
            webauthn_state: row.try_get("webauthn_state")?,
            webauthn_options: row.try_get("webauthn_options")?,
            state: row.try_get("state")?,
            signature: row.try_get("signature")?,
            reason: row.try_get("reason")?,
        })
    }

    /// F5: the stored entry, decoded again, and the digests recomputed from
    /// it and from the row. Each equals what the row stores.
    fn recompute(&self) -> Result<(Entry, [u8; 32])> {
        let entry = if self.op_signed {
            Entry::decode(&self.op)
        } else {
            decode_bare(&self.op)
        }
        .map_err(|_| corrupt())?;
        if entry.known_kind().is_none()
            || entry.kind != self.kind
            || entry.entry_hash != self.entry_hash
            || entry.sign_digest != self.sign_digest
        {
            return Err(corrupt());
        }
        let digest = group_approval_consent_digest(
            self.xid.as_bytes(),
            self.request_id,
            &self.group,
            &entry.entry_hash,
            &entry.sign_digest,
            &self.key,
            &self.nonce,
            self.iat,
            self.exp,
            self.proof,
            &self.commitment,
        );
        if digest != self.consent_digest {
            return Err(corrupt());
        }
        Ok((entry, digest))
    }

    /// The signed entry and its keys with this signature added: the one
    /// signature and the one key for an attempt begun with bare entry bytes,
    /// the stored `Proposal` with the signature merged in wire order
    /// otherwise.
    fn with_signature(&self, entry: &Entry, sig: [u8; 64]) -> Result<wire::Proposal> {
        let key = Key::Ed25519(self.key);
        if self.op_signed {
            let stored = wire::Proposal {
                op: self.op.clone(),
                keys: keys_from_bytes(&self.keys).ok_or_else(corrupt)?,
            };
            flow::merge(&stored, sig, key).map_err(|_| corrupt())
        } else {
            Ok(wire::Proposal {
                op: group_entry::signed_entry_bytes(&entry.entry_bytes, &[sig]),
                keys: vec![key],
            })
        }
    }

    /// The state before the entry, from the stored chain verified again
    /// with the attempt's `iat` as the clock, so the result is begin's.
    fn prior(&self, entry: &Entry) -> Result<Option<Prior>> {
        if is_founding(entry) {
            if group_entry::xid(&entry.entry_bytes) != self.group {
                return Err(corrupt());
            }
            return Ok(None);
        }
        let bundle = self.bundle.as_deref().ok_or_else(corrupt)?;
        accept_chain(&self.group, bundle, self.iat)
            .map(Some)
            .map_err(|_| corrupt())
    }

    /// F9: the verifier's check of the entry with the signature added.
    /// `Ok` when it is approved or open, the verifier's reason otherwise.
    fn check_signed(
        &self,
        entry: &Entry,
        sig: [u8; 64],
    ) -> Result<std::result::Result<(), Reason>> {
        let proposal = self.with_signature(entry, sig)?;
        let prior = self.prior(entry)?;
        Ok(
            match verifier_check(&self.group, prior.as_ref(), &proposal.op, &proposal.keys) {
                Ok(Checked::Applied(_)) => Ok(()),
                Ok(Checked::Unreadable(_)) => return Err(corrupt()),
                Err(reason) if is_open(reason) => Ok(()),
                Err(reason) => Err(reason),
            },
        )
    }

    fn role(&self, entry: &Entry) -> GroupApprovalRole {
        if entry.actor == self.key {
            GroupApprovalRole::Proposer
        } else {
            GroupApprovalRole::Approver
        }
    }

    /// The page's words for a pending attempt: what the entry does,
    /// computed again from the stored entry and chain.
    fn describe(&self, entry: &Entry) -> Result<(Vec<String>, Option<u64>)> {
        let prior = self.prior(entry)?;
        let outline = outline(&self.group, entry, prior.as_ref()).map_err(|_| corrupt())?;
        Ok((
            model::changes(
                prior.as_ref().map(|p| &p.state),
                &outline.next,
                &outline.body,
            ),
            outline.entry_exp,
        ))
    }

    /// The entry's own expiry, read from its body, with no chain.
    fn entry_exp(entry: &Entry) -> Option<u64> {
        model::read_body(entry).ok().and_then(|b| b.exp())
    }
}

/// The one function of this module that uses the managed signer. It takes a
/// decoded entry and signs that entry's `sign_digest`, and nothing else.
fn sign_entry(signer: &impl Signer, key: &[u8; 32], entry: &Entry) -> Option<[u8; 64]> {
    entry.known_kind()?;
    let digest: [u8; 32] = entry.sign_digest;
    let signature = signer.sign_classical(&digest).ok()?;
    if signature.alg != ClassicalAlg::Ed25519 {
        return None;
    }
    let sig: [u8; 64] = signature.bytes.try_into().ok()?;
    let verifying = group_key::ed25519_key(key).ok()?;
    group_key::verify_strict(&verifying, &digest, &sig).then_some(sig)
}

fn signed_time(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| GroupApprovalError::refused("malformed"))
}

/// The challenge the assertion's signed client data names.
fn client_data_challenge(credential: &PublicKeyCredential) -> Option<Vec<u8>> {
    use base64::Engine as _;
    let data: serde_json::Value =
        serde_json::from_slice(credential.response.client_data_json.as_ref()).ok()?;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(data.get("challenge")?.as_str()?)
        .ok()
}

impl KeysStore {
    /// The account's managed approval key: its Ed25519 operational key,
    /// for an account at C2 that has a managed blob.
    pub async fn group_approval_key(&self, xid: Xid) -> Result<Option<[u8; 32]>> {
        let row = sqlx::query(
            "SELECT rung, xid_document, (managed_key_blob IS NOT NULL) AS held
             FROM custody_records WHERE xid = $1",
        )
        .bind(xid.as_bytes().as_slice())
        .fetch_optional(self.pool())
        .await?;
        let Some(row) = row else { return Ok(None) };
        if row.try_get::<String, _>("rung")? != "c2" || !row.try_get::<bool, _>("held")? {
            return Ok(None);
        }
        let Ok(document) = decode_document(&row.try_get::<Vec<u8>, _>("xid_document")?) else {
            return Ok(None);
        };
        Ok(operational_ed25519_public(&document).ok())
    }

    /// Begin an attempt (steps B1 to B10). `start_assertion` is given for
    /// `a3` and called once, with the consent digest as the challenge.
    pub async fn begin_group_approval(
        &self,
        request: BeginGroupApproval<'_>,
        start_assertion: Option<StartAssertion<'_>>,
    ) -> Result<BegunGroupApproval> {
        // B1, what is left of it after the route read the body.
        if request.proposal.is_some() == request.entry.is_some() {
            return Err(GroupApprovalError::refused("malformed"));
        }
        if (request.proof == GroupApprovalProof::A3) != start_assertion.is_some() {
            return Err(GroupApprovalError::internal("proof"));
        }
        let iat = signed_time(request.now)?;
        // B2.
        if request.proof == GroupApprovalProof::Dev && !request.dev_enabled {
            return Err(GroupApprovalError::refused("proof-unavailable"));
        }
        // B3. The blob is not opened here.
        let key = self
            .group_approval_key(request.xid)
            .await?
            .ok_or(GroupApprovalError::refused("account-not-managed"))?;
        if request.proof == GroupApprovalProof::A3 {
            let passkeys: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM credentials
                 WHERE xid = $1 AND kind = 'passkey' AND revoked_at IS NULL",
            )
            .bind(request.xid.as_bytes().as_slice())
            .fetch_one(self.pool())
            .await?;
            if passkeys == 0 {
                return Err(GroupApprovalError::refused("no-passkey"));
            }
        }
        // B4 to B9.
        let plan = inspect(
            &request.group,
            request.xid.as_bytes(),
            &key,
            request.proposal,
            request.entry,
            request.bundle,
            request.now,
        )?;
        // B10.
        let exp = plan
            .entry_exp
            .map_or(u64::MAX, |exp| exp)
            .min(request.now.saturating_add(GROUP_APPROVAL_TTL));
        let request_id = Uuid::new_v4();
        let mut nonce = [0_u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let consent_digest = group_approval_consent_digest(
            request.xid.as_bytes(),
            request_id,
            &request.group,
            &plan.entry_hash,
            &plan.sign_digest,
            &key,
            &nonce,
            request.now,
            exp,
            request.proof,
            &request.verifier_commitment,
        );
        let (options, state) = match start_assertion {
            None => (None, None),
            Some(start) => {
                let (options, state) = start(&consent_digest).map_err(|error| {
                    tracing::error!(%error, "group approval: assertion start");
                    GroupApprovalError::internal("assertion")
                })?;
                // The stored state must hold the digest as its challenge.
                let parsed: PasskeyAuthentication = serde_json::from_slice(&state)
                    .map_err(|_| GroupApprovalError::internal("assertion"))?;
                if crate::authentication_state_challenge(&parsed)
                    .ok()
                    .is_none_or(|c| c != consent_digest)
                {
                    return Err(GroupApprovalError::internal("assertion"));
                }
                let state: serde_json::Value = serde_json::from_slice(&state)
                    .map_err(|_| GroupApprovalError::internal("assertion"))?;
                (Some(options), Some(state))
            }
        };

        let mut tx = self.pool().begin().await?;
        sqlx::query("SELECT xid FROM custody_records WHERE xid = $1 FOR UPDATE")
            .bind(request.xid.as_bytes().as_slice())
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(GroupApprovalError::refused("account-not-managed"))?;
        let live: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM group_approval_attempts
             WHERE xid = $1 AND state IS NULL AND exp > $2",
        )
        .bind(request.xid.as_bytes().as_slice())
        .bind(iat)
        .fetch_one(&mut *tx)
        .await?;
        if live >= GROUP_APPROVAL_MAX_LIVE {
            return Err(GroupApprovalError::refused("too-many-attempts"));
        }
        sqlx::query(
            "INSERT INTO group_approval_attempts
                (request_id, xid, group_xid, entry_hash, sign_digest, signing_key, kind, seq,
                 op, op_signed, keys, bundle, nonce, iat, exp, proof, verifier_commitment,
                 consent_digest, webauthn_state, webauthn_options)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16,
                     $17, $18, $19, $20)",
        )
        .bind(request_id)
        .bind(request.xid.as_bytes().as_slice())
        .bind(request.group.as_slice())
        .bind(plan.entry_hash.as_slice())
        .bind(plan.sign_digest.as_slice())
        .bind(key.as_slice())
        .bind(&plan.kind)
        .bind(signed_time(plan.seq)?)
        .bind(&plan.op)
        .bind(plan.op_signed)
        .bind(&plan.keys)
        .bind(request.bundle)
        .bind(nonce.as_slice())
        .bind(iat)
        .bind(signed_time(exp)?)
        .bind(request.proof.as_str())
        .bind(request.verifier_commitment.as_slice())
        .bind(consent_digest.as_slice())
        .bind(&state)
        .bind(&options)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(BegunGroupApproval {
            request_id,
            proof: request.proof,
            consent_digest,
            exp,
            entry_hash: plan.entry_hash,
            sign_digest: plan.sign_digest,
            key,
            role: plan.role,
            options,
        })
    }

    /// What the hosted page shows for an attempt. Reads the row and nothing
    /// else; `now` is the request's one clock read.
    pub async fn group_approval_page(
        &self,
        request_id: Uuid,
        now: u64,
    ) -> Result<GroupApprovalPage> {
        let row = sqlx::query(attempt_select!(""))
            .bind(request_id)
            .fetch_optional(self.pool())
            .await?
            .ok_or(GroupApprovalError::unknown())?;
        let attempt = Attempt::from_row(&row)?;
        let (entry, _) = attempt.recompute()?;
        // The state is decided first: an ended attempt has no bundle.
        let standing = match attempt.state.as_deref() {
            Some("signed") => GroupApprovalStanding::Signed,
            Some(_) => GroupApprovalStanding::Failed(attempt.reason.clone().unwrap_or_default()),
            None if now >= attempt.exp => GroupApprovalStanding::Expired,
            None => GroupApprovalStanding::Pending,
        };
        let pending = standing == GroupApprovalStanding::Pending;
        let (changes, entry_exp) = if pending {
            attempt.describe(&entry)?
        } else {
            (Vec::new(), Attempt::entry_exp(&entry))
        };
        Ok(GroupApprovalPage {
            request_id,
            xid: attempt.xid,
            group: attempt.group,
            entry_hash: attempt.entry_hash,
            kind: attempt.kind.clone(),
            seq: attempt.seq,
            key: attempt.key,
            role: attempt.role(&entry),
            proof: attempt.proof,
            entry_exp,
            exp: attempt.exp,
            standing,
            changes,
            options: if pending {
                attempt.webauthn_options.clone()
            } else {
                None
            },
        })
    }

    /// Finish an attempt (steps F1 to F12) in one transaction. Nothing of
    /// the signature leaves this function before the commit.
    pub async fn finish_group_approval(
        &self,
        keyring: &ManagedKeyring,
        request_id: Uuid,
        proof: GroupApprovalFinish<'_>,
        now: u64,
    ) -> Result<()> {
        let mut tx = self.pool().begin().await?;
        // F1.
        let row = sqlx::query(attempt_select!(" FOR UPDATE"))
            .bind(request_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(GroupApprovalError::unknown())?;
        let attempt = Attempt::from_row(&row)?;
        // F2.
        if attempt.state.is_some() {
            return Err(GroupApprovalError {
                status: GroupApprovalStatus::Ended,
                name: "attempt-finished",
                reason: None,
            });
        }
        // F3.
        if attempt.proof != proof.kind() {
            return Err(GroupApprovalError::refused("wrong-proof"));
        }
        // F4.
        if now >= attempt.exp {
            return Err(GroupApprovalError::refused("expired"));
        }
        // F5.
        let (entry, digest) = attempt.recompute()?;
        // F6.
        let custody = sqlx::query(
            "SELECT rung, xid_document, managed_key_blob FROM custody_records
             WHERE xid = $1 FOR UPDATE",
        )
        .bind(attempt.xid.as_bytes().as_slice())
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(GroupApprovalError::refused("account-not-managed"))?;
        let blob = custody.try_get::<Option<Vec<u8>>, _>("managed_key_blob")?;
        let current = decode_document(&custody.try_get::<Vec<u8>, _>("xid_document")?)
            .ok()
            .and_then(|document| operational_ed25519_public(&document).ok());
        let (Some(blob), true, true) = (
            blob,
            custody.try_get::<String, _>("rung")? == "c2",
            current == Some(attempt.key),
        ) else {
            return Err(GroupApprovalError::refused("account-not-managed"));
        };
        // F7.
        let refused = || GroupApprovalError::refused("passkey-refused");
        let consent: Option<(Uuid, Vec<u8>)> = match &proof {
            GroupApprovalFinish::A3 {
                webauthn,
                credential,
            } => {
                let cred_bytes = credential.get_credential_id().to_vec();
                let cred = sqlx::query(
                    "SELECT id, sign_counter FROM credentials
                     WHERE webauthn_credential_id = $1 AND xid = $2 AND kind = 'passkey'
                       AND revoked_at IS NULL
                     FOR UPDATE",
                )
                .bind(&cred_bytes)
                .bind(attempt.xid.as_bytes().as_slice())
                .fetch_optional(&mut *tx)
                .await?
                .ok_or_else(refused)?;
                let state: PasskeyAuthentication = attempt
                    .webauthn_state
                    .clone()
                    .and_then(|value| serde_json::from_value(value).ok())
                    .ok_or_else(corrupt)?;
                if crate::authentication_state_challenge(&state)
                    .ok()
                    .is_none_or(|c| c != digest)
                    || client_data_challenge(credential).is_none_or(|c| c != digest)
                {
                    return Err(refused());
                }
                let result = webauthn
                    .finish_passkey_authentication(credential, &state)
                    .map_err(|_| refused())?;
                if !result.user_verified() {
                    return Err(refused());
                }
                let stored_counter: i64 = cred.try_get("sign_counter")?;
                if !crate::accept_passkey_counter(&cred_bytes, stored_counter, result.counter()) {
                    return Err(refused());
                }
                sqlx::query(
                    "UPDATE credentials SET sign_counter = GREATEST(sign_counter, $2),
                            last_used_at = now()
                     WHERE webauthn_credential_id = $1",
                )
                .bind(&cred_bytes)
                .bind(i64::from(result.counter()))
                .execute(&mut *tx)
                .await?;
                let assertion = serde_json::to_vec(credential).map_err(|_| refused())?;
                Some((cred.try_get("id")?, assertion))
            }
            GroupApprovalFinish::Dev { consent_digest } => {
                if *consent_digest != digest.as_slice() {
                    return Err(GroupApprovalError::refused("wrong-digest"));
                }
                None
            }
        };
        // F8.
        let unavailable = || GroupApprovalError::refused("key-unavailable");
        let signer = keyring
            .open(&blob, attempt.xid, &attempt.key)
            .map_err(|_| unavailable())?;
        let sig = sign_entry(&signer, &attempt.key, &entry).ok_or_else(unavailable)?;
        drop(signer);
        // F9.
        let checked = attempt.check_signed(&entry, sig)?;
        // F10.
        let group_text = wire::b58(&attempt.group);
        let entry_text = wire::b58(&attempt.entry_hash);
        match consent {
            Some((credential_id, assertion)) => {
                let consent_id = append_consent_tx(
                    &mut tx,
                    ConsentAppend {
                        xid: attempt.xid,
                        action: ACTION,
                        audience: Some(&group_text),
                        purpose: Some(&entry_text),
                        access_level: AccessLevel::A3,
                        credential_id: Some(credential_id),
                        proof_kind: ProofKind::WebauthnAssertion,
                        proof_bytes: &assertion,
                        result: if checked.is_ok() {
                            ConsentResult::Signed
                        } else {
                            ConsentResult::Refused
                        },
                    },
                )
                .await
                .map_err(|error| {
                    tracing::error!(%error, "group approval: consent log");
                    GroupApprovalError::internal("store")
                })?;
                sqlx::query(
                    "INSERT INTO custody_events (xid, from_rung, to_rung, ceremony, consent_id)
                     VALUES ($1, 'c2', 'c2', $2, $3)",
                )
                .bind(attempt.xid.as_bytes().as_slice())
                .bind(ACTION)
                .bind(consent_id)
                .execute(&mut *tx)
                .await?;
            }
            None => {
                sqlx::query(
                    "INSERT INTO custody_events (xid, from_rung, to_rung, ceremony)
                     VALUES ($1, 'c2', 'c2', $2)",
                )
                .bind(attempt.xid.as_bytes().as_slice())
                .bind(if checked.is_ok() {
                    DEV_CEREMONY
                } else {
                    DEV_REFUSED_CEREMONY
                })
                .execute(&mut *tx)
                .await?;
            }
        }
        // F11.
        let ended_at = signed_time(now)?;
        let (state, signature, reason) = match checked {
            Ok(()) => ("signed", Some(sig.to_vec()), None),
            Err(reason) => ("failed", None, Some(reason.name())),
        };
        sqlx::query(
            "UPDATE group_approval_attempts
             SET state = $2, signature = $3, reason = $4, ended_at = $5,
                 bundle = NULL, webauthn_state = NULL
             WHERE request_id = $1",
        )
        .bind(request_id)
        .bind(state)
        .bind(signature)
        .bind(reason)
        .bind(ended_at)
        .execute(&mut *tx)
        .await?;
        // F12.
        tx.commit().await?;
        match checked {
            Ok(()) => Ok(()),
            Err(reason) => Err(GroupApprovalError::rejected(reason)),
        }
    }

    /// Give the result to the caller that began. A wrong verifier is
    /// answered exactly as an attempt that is not there. Writes nothing.
    pub async fn retrieve_group_approval(
        &self,
        request_id: Uuid,
        verifier: &str,
        now: u64,
    ) -> Result<RetrievedGroupApproval> {
        let row = sqlx::query(attempt_select!(""))
            .bind(request_id)
            .fetch_optional(self.pool())
            .await?
            .ok_or(GroupApprovalError::unknown())?;
        let attempt = Attempt::from_row(&row)?;
        if verifier_commitment(verifier) != attempt.commitment {
            return Err(GroupApprovalError::unknown());
        }
        match attempt.state.as_deref() {
            None if now >= attempt.exp => Ok(RetrievedGroupApproval::Expired),
            None => Ok(RetrievedGroupApproval::Pending),
            Some("signed") => {
                let sig: [u8; 64] = attempt
                    .signature
                    .clone()
                    .and_then(|s| s.try_into().ok())
                    .ok_or_else(corrupt)?;
                let (entry, _) = attempt.recompute()?;
                let proposal = attempt.with_signature(&entry, sig)?;
                Ok(RetrievedGroupApproval::Signed {
                    key: attempt.key,
                    sig,
                    signature: wire::Signature {
                        key: Key::Ed25519(attempt.key),
                        sig,
                    }
                    .to_bytes(),
                    proposal: proposal.to_bytes(),
                })
            }
            Some(_) => Ok(RetrievedGroupApproval::Failed {
                reason: attempt.reason.unwrap_or_default(),
            }),
        }
    }

    /// The operator's prune: delete attempts whose `exp` is at least a day
    /// past, ended or not. No request calls this.
    pub async fn prune_group_approvals(&self, now: u64) -> Result<u64> {
        let cutoff = signed_time(now.saturating_sub(GROUP_APPROVAL_PRUNE_AFTER))?;
        let done = sqlx::query("DELETE FROM group_approval_attempts WHERE exp <= $1")
            .bind(cutoff)
            .execute(self.pool())
            .await?;
        Ok(done.rows_affected())
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_arguments
)]
mod tests {
    use super::*;

    fn hex32(text: &str) -> [u8; 32] {
        hex::decode(text).unwrap().try_into().unwrap()
    }

    #[test]
    fn consent_digest_vector() {
        let digest = |proof| {
            group_approval_consent_digest(
                &[0x11; 32],
                Uuid::from_bytes([0x22; 16]),
                &[0x33; 32],
                &[0x44; 32],
                &[0x55; 32],
                &[0x66; 32],
                &[0x77; 32],
                1_700_000_000,
                1_700_000_300,
                proof,
                &[0x88; 32],
            )
        };
        assert_eq!(
            digest(GroupApprovalProof::A3),
            hex32("cf1ade0648a105ffd2c0ae7466bae84d27607a33af2d3d5916f540e22b843156")
        );
        assert_eq!(
            digest(GroupApprovalProof::Dev),
            hex32("b580c7d10ea8eb95e6391cffa871b3163d96861a4f0b9d567c106f04ce6f520a")
        );
    }

    #[test]
    fn a_digest_is_not_an_entry() {
        let refused = read(None, Some(&[0x55; 32])).err().unwrap();
        assert_eq!(refused.name, "entry-rejected");
    }
}
