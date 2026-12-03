//! What a registrar and a witness share on the wire (profile sections 2
//! and 7).
//!
//! Every body is one item of deterministic CBOR, errors included. A request
//! map is closed: a key the profile does not name is `malformed`. A response
//! map is open, and this crate writes only the keys the profile names.
//!
//! The outer container and the keys inside it are separate. A `keys` array
//! and a `Signature`'s `key` are kept as raw CBOR here, each element as its
//! own encoded bytes. A route reads an element as a `Key` only when it
//! reaches the step that checks the entry or the signature, so a bad element
//! cannot change the answer of an earlier step.
//!
//! `dcbor`'s `CBOR` is not `Send` in this build, so nothing here that a
//! handler holds across an `await` contains one: raw elements are bytes.

use axum::{
    body::Body,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use dcbor::{CBOR, CBORCase, Map};
use identikey_group::settle::{By, Receipt};

/// The profile name a `Service` map carries.
pub const PROFILE: &str = "identikey-group-service-v1";
/// The largest request body a server accepts (profile 2.1).
pub const MAX_REQUEST: usize = 131_072;
/// Nesting bound for a request body. The deepest request shape is a
/// `Settled` or `Proposal` whose keys are in the tagged form: depth 3.
const MAX_REQUEST_DEPTH: usize = 8;
/// The nesting limit of group standard §5.4, for an entry's body.
pub const MAX_BODY_DEPTH: usize = 16;

// ---------------------------------------------------------------------------
// Reading CBOR
// ---------------------------------------------------------------------------

/// Decode one deterministic CBOR item that nests at most `max_depth` deep.
///
/// `dcbor` decodes recursively, so the item is first walked without
/// recursion: every length fits in the input, nesting stays shallow, and
/// nothing trails it. Then `dcbor` reads it, and the bytes must be the ones
/// it would write.
pub fn decode(data: &[u8], max_depth: usize) -> Option<CBOR> {
    if !shallow_and_complete(data, max_depth) {
        return None;
    }
    let cbor = CBOR::try_from_data(data).ok()?;
    (cbor.to_cbor_data() == data).then_some(cbor)
}

fn shallow_and_complete(data: &[u8], max_depth: usize) -> bool {
    // Items still owed by each open container.
    let mut open: Vec<u64> = Vec::new();
    let mut pos: usize = 0;
    let mut top_read = false;
    loop {
        match open.last_mut() {
            None if top_read => break,
            None => top_read = true,
            Some(0) => {
                open.pop();
                continue;
            }
            Some(n) => *n = n.saturating_sub(1),
        }
        let Some(&initial) = data.get(pos) else {
            return false;
        };
        let major = initial >> 5;
        let info = initial & 0x1f;
        let width: usize = match info {
            0..=23 => 0,
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            _ => return false,
        };
        let Some(start) = pos.checked_add(1) else {
            return false;
        };
        let Some(end) = start.checked_add(width) else {
            return false;
        };
        let arg = if width == 0 {
            u64::from(info)
        } else {
            let Some(bytes) = data.get(start..end) else {
                return false;
            };
            bytes.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
        };
        pos = end;
        match major {
            2 | 3 => {
                let Ok(len) = usize::try_from(arg) else {
                    return false;
                };
                let Some(next) = pos.checked_add(len) else {
                    return false;
                };
                if next > data.len() {
                    return false;
                }
                pos = next;
            }
            4 => open.push(arg),
            5 => {
                let Some(items) = arg.checked_mul(2) else {
                    return false;
                };
                open.push(items);
            }
            6 => open.push(1),
            _ => {}
        }
        if open.len() > max_depth {
            return false;
        }
        let left = data.len().saturating_sub(pos) as u64;
        if open.iter().any(|n| *n > left) {
            return false;
        }
    }
    pos == data.len()
}

/// A map with text keys, read field by field.
struct Fields<'a>(Vec<(&'a str, &'a CBOR)>);

impl<'a> Fields<'a> {
    fn of(cbor: &'a CBOR) -> Option<Self> {
        let map: &Map = cbor.as_map()?;
        let mut out = Vec::with_capacity(map.len());
        for (k, v) in map.iter() {
            out.push((k.as_text()?, v));
        }
        Some(Fields(out))
    }

    fn get(&self, name: &str) -> Option<&'a CBOR> {
        self.0.iter().find(|(k, _)| *k == name).map(|(_, v)| *v)
    }

    /// Every key is one of `allowed`: the map is closed.
    fn closed(&self, allowed: &[&str]) -> Option<()> {
        self.0
            .iter()
            .all(|(k, _)| allowed.contains(k))
            .then_some(())
    }
}

/// The unsigned integer a CBOR item is, if it is one.
pub fn as_unsigned(cbor: &CBOR) -> Option<u64> {
    match cbor.as_case() {
        CBORCase::Unsigned(n) => Some(*n),
        _ => None,
    }
}

/// `[+ item]`: an array that is not empty, each element left as it is, in
/// its own encoding.
fn non_empty_array(cbor: &CBOR) -> Option<Vec<Vec<u8>>> {
    let items = cbor.as_array()?;
    (!items.is_empty()).then(|| items.iter().map(CBOR::to_cbor_data).collect())
}

/// The array of raw elements, as one CBOR item. Each element is the
/// encoding of one item, as [`non_empty_array`] and the store keep them.
pub fn raw_array(items: &[Vec<u8>]) -> CBOR {
    CBOR::from(
        items
            .iter()
            .filter_map(|item| CBOR::try_from_data(item).ok())
            .collect::<Vec<CBOR>>(),
    )
}

// ---------------------------------------------------------------------------
// Request shapes
// ---------------------------------------------------------------------------

/// A `Proposal` (profile 2.3) as a request carries it. `keys` is known to
/// be a non-empty array; its elements are not read yet.
#[derive(Clone, Debug)]
pub struct RawProposal {
    pub op: Vec<u8>,
    pub keys: Vec<Vec<u8>>,
}

impl RawProposal {
    pub fn from_bytes(body: &[u8]) -> Option<RawProposal> {
        let c = decode(body, MAX_REQUEST_DEPTH)?;
        let f = Fields::of(&c)?;
        f.closed(&["op", "keys"])?;
        Some(RawProposal {
            op: f.get("op")?.as_byte_string()?.to_vec(),
            keys: non_empty_array(f.get("keys")?)?,
        })
    }
}

/// A `Signature` (profile 2.3) as a request carries it. `key` is present
/// and not read yet.
#[derive(Clone, Debug)]
pub struct RawSignature {
    pub key: Vec<u8>,
    pub sig: [u8; 64],
}

impl RawSignature {
    pub fn from_bytes(body: &[u8]) -> Option<RawSignature> {
        let c = decode(body, MAX_REQUEST_DEPTH)?;
        let f = Fields::of(&c)?;
        f.closed(&["key", "sig"])?;
        Some(RawSignature {
            key: f.get("key")?.to_cbor_data(),
            sig: f.get("sig")?.as_byte_string()?.try_into().ok()?,
        })
    }
}

/// A `Settled` (group standard §13) as a request carries it: the five-key
/// closed map, read as the verifier reads one inside a bundle. `keys` is a
/// non-empty array whose elements are not read yet.
#[derive(Clone, Debug)]
pub struct RawSettled {
    pub op: Vec<u8>,
    pub keys: Vec<Vec<u8>>,
    pub receipt: Receipt,
}

impl RawSettled {
    pub fn from_bytes(body: &[u8]) -> Option<RawSettled> {
        RawSettled::from_cbor(&decode(body, MAX_REQUEST_DEPTH)?)
    }

    pub fn from_cbor(c: &CBOR) -> Option<RawSettled> {
        let f = Fields::of(c)?;
        f.closed(&["op", "keys", "by", "time", "receipt"])?;
        let op = f.get("op")?.as_byte_string()?.to_vec();
        let keys = non_empty_array(f.get("keys")?)?;
        let by = By::from_text(f.get("by")?.as_text()?)?;
        let time = as_unsigned(f.get("time")?)?;
        let sig: [u8; 64] = f.get("receipt")?.as_byte_string()?.try_into().ok()?;
        Some(RawSettled {
            op,
            keys,
            receipt: Receipt { by, time, sig },
        })
    }

    /// The `Settled` map, written from what was read.
    pub fn to_cbor(&self) -> CBOR {
        let mut m = Map::new();
        m.insert("op", CBOR::to_byte_string(&self.op));
        m.insert("keys", raw_array(&self.keys));
        m.insert("by", self.receipt.by.as_str());
        m.insert("time", self.receipt.time);
        m.insert("receipt", CBOR::to_byte_string(self.receipt.sig));
        CBOR::from(m)
    }
}

/// The `Settled` items of a `LogBundle` (group standard §13), for a witness
/// to inspect and import at admission. Whether a bundle is well-formed is
/// the verifier's answer; this reader is only used on one it called so.
#[derive(Clone, Debug)]
pub struct RawBundle {
    pub entries: Vec<RawSettled>,
    pub rival: Vec<RawSettled>,
}

impl RawBundle {
    pub fn from_bytes(bundle: &[u8]) -> Option<RawBundle> {
        let c = decode(bundle, MAX_BODY_DEPTH)?;
        let f = Fields::of(&c)?;
        f.closed(&["v", "entries", "rival", "head"])?;
        let list = |c: &CBOR| {
            c.as_array()?
                .iter()
                .map(RawSettled::from_cbor)
                .collect::<Option<Vec<RawSettled>>>()
        };
        Some(RawBundle {
            entries: list(f.get("entries")?)?,
            rival: match f.get("rival") {
                None => Vec::new(),
                Some(r) => list(r)?,
            },
        })
    }
}

/// The body of a head request (profile 6.6): `{ ? "nonce": bstr }`, the
/// nonce 32 bytes. An absent nonce is 32 zero bytes.
pub fn head_request(body: &[u8]) -> Option<[u8; 32]> {
    let c = decode(body, MAX_REQUEST_DEPTH)?;
    let f = Fields::of(&c)?;
    f.closed(&["nonce"])?;
    match f.get("nonce") {
        None => Some([0u8; 32]),
        Some(n) => n.as_byte_string()?.try_into().ok(),
    }
}

/// The most keys a custody request names (profile 10.2): a full roster and
/// an exit key.
pub const MAX_CUSTODY_KEYS: usize = 2_049;

/// The body of a custody request (profile 10.2): `{ "keys": [+ Key] }`, at
/// most [`MAX_CUSTODY_KEYS`], each element a `Key`.
pub fn custody_request(body: &[u8]) -> Option<Vec<identikey_group::Key>> {
    let c = decode(body, MAX_REQUEST_DEPTH)?;
    let f = Fields::of(&c)?;
    f.closed(&["keys"])?;
    let items = f.get("keys")?.as_array()?;
    if items.is_empty() || items.len() > MAX_CUSTODY_KEYS {
        return None;
    }
    items
        .iter()
        .map(|k| identikey_group::Key::from_cbor(k).ok())
        .collect()
}

// ---------------------------------------------------------------------------
// Response shapes
// ---------------------------------------------------------------------------

/// `Tip` (profile 2.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tip {
    pub seq: u64,
    pub entry: [u8; 32],
}

impl Tip {
    pub fn to_cbor(&self) -> CBOR {
        let mut m = Map::new();
        m.insert("seq", self.seq);
        m.insert("entry", CBOR::to_byte_string(self.entry));
        CBOR::from(m)
    }
}

/// Where a delivered settled entry went (profile 2.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlacedAs {
    Chain,
    Rival,
    Known,
    Ignored,
}

impl PlacedAs {
    pub const fn as_str(self) -> &'static str {
        match self {
            PlacedAs::Chain => "chain",
            PlacedAs::Rival => "rival",
            PlacedAs::Known => "known",
            PlacedAs::Ignored => "ignored",
        }
    }
}

/// The head map of group standard §13.
pub fn head_cbor(head: &identikey_group::Head) -> CBOR {
    let mut m = Map::new();
    m.insert("seq", head.seq);
    m.insert("entry", CBOR::to_byte_string(head.entry));
    m.insert("time", head.time);
    m.insert("nonce", CBOR::to_byte_string(head.nonce));
    m.insert("sig", CBOR::to_byte_string(head.sig));
    CBOR::from(m)
}

/// The answer of the custody route (profile 10.2).
pub fn custody_cbor(held: &[identikey_group::Key], time: u64) -> CBOR {
    let mut m = Map::new();
    m.insert(
        "held",
        CBOR::from(held.iter().map(|k| k.to_cbor()).collect::<Vec<_>>()),
    );
    m.insert("time", time);
    CBOR::from(m)
}

/// `Placed` (profile 2.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placed {
    pub tip: Option<Tip>,
    pub placed: PlacedAs,
}

impl Placed {
    pub fn to_cbor(&self) -> CBOR {
        let mut m = Map::new();
        if let Some(t) = &self.tip {
            m.insert("tip", t.to_cbor());
        }
        m.insert("placed", self.placed.as_str());
        CBOR::from(m)
    }
}

/// The status of a proposal (profile 5.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Open,
    Approved,
    Settled,
    Superseded,
    Expired,
}

impl Status {
    pub const fn as_str(self) -> &'static str {
        match self {
            Status::Open => "open",
            Status::Approved => "approved",
            Status::Settled => "settled",
            Status::Superseded => "superseded",
            Status::Expired => "expired",
        }
    }
}

/// `ProposalView` (profile 5.6). `keys` is the encoded array of keys, one
/// per signature in wire order.
#[derive(Clone, Debug)]
pub struct ProposalView {
    pub entry: [u8; 32],
    pub seq: u64,
    pub op: Vec<u8>,
    pub keys: Vec<u8>,
    pub exp: Option<u64>,
    pub status: Status,
}

impl ProposalView {
    pub fn to_cbor(&self) -> CBOR {
        let mut m = Map::new();
        m.insert("entry", CBOR::to_byte_string(self.entry));
        m.insert("seq", self.seq);
        m.insert("op", CBOR::to_byte_string(&self.op));
        m.insert(
            "keys",
            CBOR::try_from_data(&self.keys).unwrap_or_else(|_| CBOR::from(Vec::<CBOR>::new())),
        );
        if let Some(exp) = self.exp {
            m.insert("exp", exp);
        }
        m.insert("status", self.status.as_str());
        CBOR::from(m)
    }
}

/// `Service` (profile 2.3). `keys` is for the witness role; `witnesses` is
/// a registrar's hint list, and a hint is not authority.
#[derive(Clone, Debug, Default)]
pub struct Service {
    pub roles: Vec<&'static str>,
    pub keys: Vec<identikey_group::Key>,
    pub witnesses: Vec<(identikey_group::Key, String)>,
}

impl Service {
    pub fn to_cbor(&self) -> CBOR {
        let mut m = Map::new();
        m.insert("profile", PROFILE);
        m.insert(
            "roles",
            CBOR::from(
                self.roles
                    .iter()
                    .map(|r| CBOR::from(*r))
                    .collect::<Vec<_>>(),
            ),
        );
        if !self.keys.is_empty() {
            m.insert(
                "keys",
                CBOR::from(self.keys.iter().map(|k| k.to_cbor()).collect::<Vec<_>>()),
            );
        }
        if !self.witnesses.is_empty() {
            let list: Vec<CBOR> = self
                .witnesses
                .iter()
                .map(|(key, url)| {
                    let mut w = Map::new();
                    w.insert("key", key.to_cbor());
                    w.insert("url", url.as_str());
                    CBOR::from(w)
                })
                .collect();
            m.insert("witnesses", CBOR::from(list));
        }
        CBOR::from(m)
    }
}

// ---------------------------------------------------------------------------
// Errors (profile section 7)
// ---------------------------------------------------------------------------

/// A name of the table of profile section 7. The status is fixed by the
/// name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorName {
    Malformed,
    Unauthorized,
    UnknownGroup,
    NotFounded,
    UnknownProposal,
    UnknownSequence,
    ParentNotTip,
    ParentUnknown,
    SequenceSettled,
    KeySigned,
    NotWitness,
    WitnessRecovering,
    GroupConflict,
    GroupUnsupported,
    Retired,
    EntryRejected,
    NotApproved,
    NotSettled,
    Unreadable,
    Expired,
    Limit,
    Unavailable,
}

impl ErrorName {
    pub const fn name(self) -> &'static str {
        match self {
            ErrorName::Malformed => "malformed",
            ErrorName::Unauthorized => "unauthorized",
            ErrorName::UnknownGroup => "unknown-group",
            ErrorName::NotFounded => "not-founded",
            ErrorName::UnknownProposal => "unknown-proposal",
            ErrorName::UnknownSequence => "unknown-sequence",
            ErrorName::ParentNotTip => "parent-not-tip",
            ErrorName::ParentUnknown => "parent-unknown",
            ErrorName::SequenceSettled => "sequence-settled",
            ErrorName::KeySigned => "key-signed",
            ErrorName::NotWitness => "not-witness",
            ErrorName::WitnessRecovering => "witness-recovering",
            ErrorName::GroupConflict => "group-conflict",
            ErrorName::GroupUnsupported => "group-unsupported",
            ErrorName::Retired => "retired",
            ErrorName::EntryRejected => "entry-rejected",
            ErrorName::NotApproved => "not-approved",
            ErrorName::NotSettled => "not-settled",
            ErrorName::Unreadable => "unreadable",
            ErrorName::Expired => "expired",
            ErrorName::Limit => "limit",
            ErrorName::Unavailable => "unavailable",
        }
    }

    pub const fn status(self) -> StatusCode {
        match self {
            ErrorName::Malformed => StatusCode::BAD_REQUEST,
            ErrorName::Unauthorized => StatusCode::FORBIDDEN,
            ErrorName::UnknownGroup
            | ErrorName::NotFounded
            | ErrorName::UnknownProposal
            | ErrorName::UnknownSequence => StatusCode::NOT_FOUND,
            ErrorName::ParentNotTip
            | ErrorName::ParentUnknown
            | ErrorName::SequenceSettled
            | ErrorName::KeySigned
            | ErrorName::NotWitness
            | ErrorName::WitnessRecovering
            | ErrorName::GroupConflict
            | ErrorName::GroupUnsupported
            | ErrorName::Retired => StatusCode::CONFLICT,
            ErrorName::EntryRejected
            | ErrorName::NotApproved
            | ErrorName::NotSettled
            | ErrorName::Unreadable
            | ErrorName::Expired => StatusCode::UNPROCESSABLE_ENTITY,
            ErrorName::Limit => StatusCode::TOO_MANY_REQUESTS,
            ErrorName::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }
}

/// A refusal: the `Error` map of profile section 7 with its status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub error: ErrorName,
    /// A name of group standard §17.1, where the table says one is given.
    pub reason: Option<&'static str>,
    pub seq: Option<u64>,
    pub entry: Option<[u8; 32]>,
    pub tip: Option<Tip>,
}

impl Refusal {
    pub const fn new(error: ErrorName) -> Refusal {
        Refusal {
            error,
            reason: None,
            seq: None,
            entry: None,
            tip: None,
        }
    }

    pub const fn reason(mut self, reason: &'static str) -> Refusal {
        self.reason = Some(reason);
        self
    }

    pub const fn seq(mut self, seq: u64) -> Refusal {
        self.seq = Some(seq);
        self
    }

    pub const fn entry(mut self, entry: [u8; 32]) -> Refusal {
        self.entry = Some(entry);
        self
    }

    pub const fn tip(mut self, tip: Option<Tip>) -> Refusal {
        self.tip = tip;
        self
    }

    pub fn to_cbor(&self) -> CBOR {
        let mut m = Map::new();
        m.insert("error", self.error.name());
        if let Some(reason) = self.reason {
            m.insert("reason", reason);
        }
        if let Some(seq) = self.seq {
            m.insert("seq", seq);
        }
        if let Some(entry) = self.entry {
            m.insert("entry", CBOR::to_byte_string(entry));
        }
        if let Some(tip) = &self.tip {
            m.insert("tip", tip.to_cbor());
        }
        CBOR::from(m)
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        cbor_response(self.error.status(), &self.to_cbor())
    }
}

/// A response whose body is one CBOR item, marked `no-store` (profile 2.1).
pub fn cbor_response(status: StatusCode, body: &CBOR) -> Response {
    bytes_response(status, body.to_cbor_data())
}

/// The same for bytes that are already one CBOR item.
pub fn bytes_response(status: StatusCode, body: Vec<u8>) -> Response {
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/cbor"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Read a request body of at most [`MAX_REQUEST`] bytes. A longer one is
/// refused `limit` and is not decoded (profile 2.1, section 9).
pub async fn read_body(body: Body) -> Result<Vec<u8>, Refusal> {
    match axum::body::to_bytes(body, MAX_REQUEST).await {
        Ok(bytes) => Ok(bytes.to_vec()),
        // The only failure a well-behaved client can cause is the length.
        Err(_) => Err(Refusal::new(ErrorName::Limit)),
    }
}

// ---------------------------------------------------------------------------
// Path forms (profile 2.2)
// ---------------------------------------------------------------------------

/// A 32-byte path value: base58btc of exactly 32 bytes, and the one text of
/// those bytes.
pub fn bytes32_from_path(text: &str) -> Option<[u8; 32]> {
    let bytes: [u8; 32] = bs58::decode(text).into_vec().ok()?.try_into().ok()?;
    (bs58::encode(bytes).into_string() == text).then_some(bytes)
}

/// The base58btc text of a 32-byte value.
pub fn bytes32_to_path(bytes: &[u8; 32]) -> String {
    bs58::encode(bytes).into_string()
}

/// A sequence in a path: decimal digits, no leading zero except `0`.
pub fn seq_from_path(text: &str) -> Option<u64> {
    if text.is_empty()
        || (text.len() > 1 && text.starts_with('0'))
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    text.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_32_byte_value_has_one_path_text() {
        let bytes = [7u8; 32];
        let text = bytes32_to_path(&bytes);
        assert_eq!(bytes32_from_path(&text), Some(bytes));
        // Not base58, the wrong length, and a text that is not canonical.
        assert_eq!(bytes32_from_path("0OIl"), None);
        assert_eq!(
            bytes32_from_path(&bs58::encode([7u8; 31]).into_string()),
            None
        );
        assert_eq!(
            bytes32_from_path(&bs58::encode([7u8; 33]).into_string()),
            None
        );
        assert_eq!(bytes32_from_path(&format!("{text} ")), None);
        assert_eq!(bytes32_from_path(""), None);
    }

    #[test]
    fn a_sequence_has_one_path_text() {
        assert_eq!(seq_from_path("0"), Some(0));
        assert_eq!(seq_from_path("17"), Some(17));
        assert_eq!(seq_from_path("18446744073709551615"), Some(u64::MAX));
        for bad in [
            "",
            "00",
            "017",
            "+1",
            "-1",
            "1 ",
            "1.0",
            "0x1",
            "18446744073709551616",
        ] {
            assert_eq!(seq_from_path(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_request_map_is_closed_and_its_keys_stay_raw() {
        let mut m = Map::new();
        m.insert("op", CBOR::to_byte_string([1u8, 2, 3]));
        m.insert("keys", CBOR::from(vec![CBOR::from(5u64)]));
        let ok = CBOR::from(m.clone()).to_cbor_data();
        let read = RawProposal::from_bytes(&ok);
        assert!(
            read.is_some_and(|p| p.keys.len() == 1),
            "a bad element is not a container fault"
        );

        m.insert("extra", 1u64);
        assert!(RawProposal::from_bytes(&CBOR::from(m).to_cbor_data()).is_none());

        let mut empty = Map::new();
        empty.insert("op", CBOR::to_byte_string([1u8]));
        empty.insert("keys", CBOR::from(Vec::<CBOR>::new()));
        assert!(RawProposal::from_bytes(&CBOR::from(empty).to_cbor_data()).is_none());

        let mut no_key = Map::new();
        no_key.insert("sig", CBOR::to_byte_string([0u8; 64]));
        assert!(RawSignature::from_bytes(&CBOR::from(no_key).to_cbor_data()).is_none());
    }

    #[test]
    fn deep_nesting_and_trailing_bytes_are_refused() {
        let mut deep = vec![0x81u8; 60_000];
        deep.push(0x00);
        assert!(decode(&deep, MAX_REQUEST_DEPTH).is_none());
        assert!(decode(&[0x00, 0x00], MAX_REQUEST_DEPTH).is_none());
        assert!(decode(&[], MAX_REQUEST_DEPTH).is_none());
        // Not deterministic: the integer 0 in two bytes.
        assert!(decode(&[0x18, 0x00], MAX_REQUEST_DEPTH).is_none());
        assert!(decode(&[0x00], MAX_REQUEST_DEPTH).is_some());
    }

    #[test]
    fn every_error_has_the_status_of_the_table() {
        assert_eq!(ErrorName::Malformed.status(), StatusCode::BAD_REQUEST);
        assert_eq!(ErrorName::UnknownProposal.status(), StatusCode::NOT_FOUND);
        assert_eq!(ErrorName::KeySigned.status(), StatusCode::CONFLICT);
        assert_eq!(
            ErrorName::Unreadable.status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(ErrorName::Limit.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            ErrorName::Unavailable.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
}
