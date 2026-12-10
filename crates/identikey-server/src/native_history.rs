//! Native history service (`identikey-native-history-service-v1`).
//!
//! Change `add-native-history-resolution`, bead `identikey-core-quf.7`.
//! The contract is `groups/identikey-core-quf.7/design-draft.md` (r5).
//!
//! Mounted at `/native-history` only when `IDENTIKEY_NATIVE_HISTORY` is
//! exactly `1`. Unset is 404 for the whole path. Any other value fails
//! boot. `identikey-server native-history serve` runs it alone.
//!
//! A host serves a XID only when that XID's own signed document names
//! the host's base. For any other XID, GET and POST read no table: the
//! served check is a lookup in a set held in memory. Nothing here says
//! whether the host holds an identity that did not name it.
//!
//! Log lines hold a route, an outcome from this module's own vocabulary,
//! and for a served XID its base58 form, a sequence, and a digest. They
//! never hold a source address, and never text taken from a record or a
//! document.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::ConnectInfo;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use identikey_auth::browser_approval::ApprovalTranscript;
use identikey_auth::native_state::{NativeState, RawSig, document_projection};
use identikey_keys::Xid;
use identikey_keys::native_authority::{
    DocumentPut, HeadStatus, MAX_DOCUMENT, NativeAuthority, Outcome, PublicHistory, RecordDigest,
    StoreError, committed_document,
};
use sha2::{Digest, Sha256};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::BoxError;

pub const FLAG: &str = "IDENTIKEY_NATIVE_HISTORY";
pub const BASE_ENV: &str = "IDENTIKEY_NATIVE_HISTORY_BASE";
pub const SOUND_ENV: &str = "IDENTIKEY_NATIVE_CLASSICAL_SOUND";
pub const BASE: &str = "/native-history";
pub const SERVICE: &str = "identikey-native-history-service-v1";
pub const FORMAT: &str = "identikey-native-history/1";

const MAX_RECORD: usize = 65_536;
const MAX_SIGS: usize = 4;
const ED_SIG: usize = 64;
const PQ_SIG: usize = 4_627;
const MAX_URI: usize = 255;

/// A setting as it was set: `None` only when the variable is absent. A
/// value that is not Unicode is an error, never "unset".
pub fn setting(name: &str) -> Result<Option<String>, BoxError> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{name} is not valid Unicode").into()),
    }
}

/// Unset is off. Exactly `1` is on. Any other set value stops the boot:
/// an empty value, a padded `1`, `true`. Nothing is trimmed.
pub fn flag_from_env(raw: Option<&str>) -> Result<bool, BoxError> {
    match raw {
        None => Ok(false),
        Some("1") => Ok(true),
        Some(_) => Err(format!("{FLAG} must be unset or exactly 1").into()),
    }
}

// ---------------------------------------------------------------------
// Declared endpoints (standard section 3)
// ---------------------------------------------------------------------

/// Checks one declared-host URI and returns the form hosts are compared
/// in: lower-case host, no default port, one trailing `/` dropped.
pub fn declared_uri(raw: &str) -> Result<String, &'static str> {
    if raw.len() > MAX_URI {
        return Err("too-long");
    }
    if raw.is_empty() || raw.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err("syntax");
    }
    let Some(rest) = raw
        .get(..8)
        .filter(|p| p.eq_ignore_ascii_case("https://"))
        .and_then(|_| raw.get(8..))
    else {
        return Err("scheme");
    };
    if rest.contains('?') {
        return Err("query");
    }
    if rest.contains('#') {
        return Err("fragment");
    }
    let (authority, path) = match rest.find('/') {
        Some(at) => (rest.get(..at).unwrap_or(""), rest.get(at..).unwrap_or("")),
        None => (rest, ""),
    };
    if authority.contains('@') {
        return Err("userinfo");
    }
    for segment in path.split('/') {
        let lower = segment.to_ascii_lowercase().replace("%2e", ".");
        if lower == "." || lower == ".." {
            return Err("dot-segment");
        }
    }
    if path.contains("//") || path.contains('\\') {
        return Err("syntax");
    }
    let parsed = url::Url::parse(raw).map_err(|_| "syntax")?;
    let host = match parsed.host() {
        Some(url::Host::Domain(name)) => name.to_ascii_lowercase(),
        Some(_) => return Err("host"),
        None => return Err("host"),
    };
    // A DNS name, by its own grammar and not by what a URL parser lets
    // through: labels of letters, digits and `-`, 1 to 63 bytes, no `-`
    // at either end, at most 253 bytes, no trailing dot, not all digits.
    let label_ok = |label: &str| {
        (1..=63).contains(&label.len())
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    // The port is read from the written text: 1 to 5 digits, at most
    // 65535. A URL parser takes `host:` and `host:000443` and repairs
    // them; the standard does not.
    let (written, port) = match authority.rsplit_once(':') {
        Some((name, digits)) => {
            if !(1..=5).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(if name.contains('[') || name.contains(':') { "host" } else { "syntax" });
            }
            match digits.parse::<u32>() {
                Ok(n) if n <= 65_535 => (name, Some(n)),
                _ => return Err("syntax"),
            }
        }
        _ => (authority, None),
    };
    if host.len() > 253
        || !written.eq_ignore_ascii_case(&host)
        || !host.split('.').all(label_ok)
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.split('.').all(|label| label.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("host");
    }
    let mut out = format!("https://{host}");
    if let Some(port) = port.filter(|p| *p != 443) {
        out.push_str(&format!(":{port}"));
    }
    out.push_str(path.strip_suffix('/').unwrap_or(path));
    Ok(out)
}

/// The host name of a URI that `declared_uri` accepted.
#[cfg(test)]
fn host_of(normal: &str) -> &str {
    let rest = normal.get(8..).unwrap_or("");
    let end = rest.find(['/', ':']).unwrap_or(rest.len());
    rest.get(..end).unwrap_or("")
}

/// Checks a whole declared set: 2 to 5 entries, each valid, no two with
/// one host name. The host does not need this. It is here so the rule
/// and the vectors have one implementation on the server side.
#[cfg(test)]
pub fn declared_set(uris: &[&str]) -> Result<Vec<String>, &'static str> {
    if !(2..=5).contains(&uris.len()) {
        return Err("count");
    }
    let mut out: Vec<String> = Vec::new();
    for uri in uris {
        let normal = declared_uri(uri)?;
        if out.iter().any(|have| host_of(have) == host_of(&normal)) {
            return Err("duplicate-host");
        }
        out.push(normal);
    }
    Ok(out)
}

/// The `resolution_methods` of a document, as written. `None` when the
/// bytes do not decode as a XID document.
fn document_hosts(bytes: &[u8]) -> Option<Vec<String>> {
    let envelope = bc_envelope::Envelope::try_from_cbor_data(bytes.to_vec()).ok()?;
    let doc =
        bc_xid::XIDDocument::from_envelope(&envelope, None, bc_xid::XIDVerifySignature::None)
            .ok()?;
    Some(
        doc.resolution_methods()
            .iter()
            .map(ToString::to_string)
            .collect(),
    )
}

fn document_names(bytes: &[u8], base: &str) -> bool {
    document_hosts(bytes).is_some_and(|hosts| {
        hosts
            .iter()
            .any(|uri| declared_uri(uri).is_ok_and(|normal| normal == base))
    })
}

// ---------------------------------------------------------------------
// Canonical CBOR, the subset the wire uses
// ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Value {
    Uint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    Map(Vec<(String, Value)>),
}

impl Value {
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }

    /// Decodes, and refuses a repeated map key at any depth and bytes
    /// that do not re-encode to themselves.
    pub(crate) fn canonical(data: &[u8]) -> Option<Self> {
        let mut cur = Cursor {
            data,
            pos: 0,
            depth: 0,
        };
        let value = cur.read()?;
        (cur.pos == data.len() && value.to_bytes() == data).then_some(value)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Uint(n) => head(0, *n, out),
            Self::Bytes(b) => {
                head(2, b.len() as u64, out);
                out.extend_from_slice(b);
            }
            Self::Text(s) => {
                head(3, s.len() as u64, out);
                out.extend_from_slice(s.as_bytes());
            }
            Self::Array(items) => {
                head(4, items.len() as u64, out);
                for item in items {
                    item.encode(out);
                }
            }
            Self::Map(entries) => {
                let mut encoded: Vec<(Vec<u8>, &Value)> = entries
                    .iter()
                    .map(|(key, value)| {
                        let mut kb = Vec::new();
                        head(3, key.len() as u64, &mut kb);
                        kb.extend_from_slice(key.as_bytes());
                        (kb, value)
                    })
                    .collect();
                encoded.sort_by(|a, b| a.0.cmp(&b.0));
                head(5, encoded.len() as u64, out);
                for (key, value) in encoded {
                    out.extend_from_slice(&key);
                    value.encode(out);
                }
            }
        }
    }

    fn map(&self) -> Option<&[(String, Value)]> {
        match self {
            Self::Map(entries) => Some(entries),
            _ => None,
        }
    }

    fn field(&self, key: &str) -> Option<&Value> {
        self.map()?.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    fn bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b),
            _ => None,
        }
    }

    fn text(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s),
            _ => None,
        }
    }

    fn uint(&self) -> Option<u64> {
        match self {
            Self::Uint(n) => Some(*n),
            _ => None,
        }
    }

    fn array(&self) -> Option<&[Value]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    fn only(&self, allowed: &[&str]) -> bool {
        self.map()
            .is_some_and(|m| m.iter().all(|(k, _)| allowed.contains(&k.as_str())))
    }
}

fn head(major: u8, n: u64, out: &mut Vec<u8>) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if n <= 0xff {
        out.push(m | 24);
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(m | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n <= 0xffff_ffff {
        out.push(m | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
    depth: u8,
}

impl<'a> Cursor<'a> {
    fn read(&mut self) -> Option<Value> {
        if self.depth > 16 {
            return None;
        }
        let (major, n) = self.head()?;
        match major {
            0 => Some(Value::Uint(n)),
            2 => Some(Value::Bytes(self.take(n)?.to_vec())),
            3 => Some(Value::Text(
                std::str::from_utf8(self.take(n)?).ok()?.to_string(),
            )),
            4 => {
                // Each item is at least one byte, so a count past the
                // remaining bytes is refused before anything is reserved.
                if n > (self.data.len() - self.pos) as u64 {
                    return None;
                }
                self.depth += 1;
                let mut items = Vec::new();
                for _ in 0..n {
                    items.push(self.read()?);
                }
                self.depth -= 1;
                Some(Value::Array(items))
            }
            5 => {
                if n > (self.data.len() - self.pos) as u64 {
                    return None;
                }
                self.depth += 1;
                let mut map = Vec::new();
                for _ in 0..n {
                    let Value::Text(key) = self.read()? else {
                        return None;
                    };
                    // A map has no key twice, also when the two values are
                    // equal. Re-encoding does not catch that: two equal keys
                    // already in order encode to the same bytes.
                    if map.iter().any(|(have, _)| *have == key) {
                        return None;
                    }
                    map.push((key, self.read()?));
                }
                self.depth -= 1;
                Some(Value::Map(map))
            }
            _ => None,
        }
    }

    fn head(&mut self) -> Option<(u8, u64)> {
        let byte = *self.data.get(self.pos)?;
        self.pos += 1;
        let more = byte & 0x1f;
        let n = match more {
            0..=23 => u64::from(more),
            24 => u64::from(*self.take(1)?.first()?),
            25 => u64::from(u16::from_be_bytes(self.take(2)?.try_into().ok()?)),
            26 => u64::from(u32::from_be_bytes(self.take(4)?.try_into().ok()?)),
            27 => u64::from_be_bytes(self.take(8)?.try_into().ok()?),
            _ => return None,
        };
        Some((byte >> 5, n))
    }

    fn take(&mut self, n: u64) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(usize::try_from(n).ok()?)?;
        let slice = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }
}

// ---------------------------------------------------------------------
// Wire forms
// ---------------------------------------------------------------------

#[derive(Clone, Debug)]
pub(crate) struct Signed {
    pub record: Vec<u8>,
    pub sigs: Vec<RawSig>,
}

impl Signed {
    pub(crate) fn digest(&self) -> [u8; 32] {
        sha256(&self.record)
    }

    pub(crate) fn value(&self) -> Value {
        Value::Map(vec![
            ("record".into(), Value::Bytes(self.record.clone())),
            (
                "sigs".into(),
                Value::Array(
                    self.sigs
                        .iter()
                        .map(|s| {
                            Value::Map(vec![
                                ("alg".into(), Value::Text(s.alg.clone())),
                                ("sig".into(), Value::Bytes(s.sig.clone())),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
    }

    fn from_value(v: &Value) -> Option<Self> {
        if !v.only(&["record", "sigs"]) {
            return None;
        }
        let record = v.field("record")?.bytes()?.to_vec();
        let mut sigs = Vec::new();
        for item in v.field("sigs")?.array()? {
            if !item.only(&["alg", "sig"]) {
                return None;
            }
            sigs.push(RawSig {
                alg: item.field("alg")?.text()?.to_string(),
                sig: item.field("sig")?.bytes()?.to_vec(),
            });
        }
        Some(Self { record, sigs })
    }

    /// The verifier's own shape rule (`parse_sigs`), and the store's
    /// size limits. A function of the bytes alone.
    fn well_formed(&self) -> bool {
        if self.record.is_empty() || self.record.len() > MAX_RECORD || self.sigs.len() > MAX_SIGS {
            return false;
        }
        self.sigs.iter().all(|s| match s.alg.as_str() {
            "ed25519" => s.sig.len() == ED_SIG,
            "ml-dsa-87" => s.sig.len() == PQ_SIG,
            _ => false,
        })
    }
}

/// The fields of a record this service reads. It never decides validity
/// from them: that is the verifier's.
struct Fields {
    xid: [u8; 32],
    seq: u64,
    prev: Option<[u8; 32]>,
    value: Value,
}

fn fields(record: &[u8]) -> Option<Fields> {
    let value = Value::canonical(record)?;
    let xid = <[u8; 32]>::try_from(value.field("xid")?.bytes()?).ok()?;
    let seq = value.field("seq")?.uint()?;
    if seq == 0 {
        return None;
    }
    let prev = match value.field("prev") {
        Some(p) => Some(<[u8; 32]>::try_from(p.bytes()?).ok()?),
        None => None,
    };
    if (seq == 1) != prev.is_none() {
        return None;
    }
    Some(Fields {
        xid,
        seq,
        prev,
        value,
    })
}

#[derive(Clone, Debug)]
pub(crate) struct Bundle {
    pub xid: [u8; 32],
    pub chain: Vec<Signed>,
    pub other: Vec<Signed>,
    pub head: [u8; 32],
    pub document: Option<Vec<u8>>,
}

impl Bundle {
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let list = |items: &[Signed]| Value::Array(items.iter().map(Signed::value).collect());
        let mut map = vec![
            ("format".into(), Value::Text(FORMAT.into())),
            ("xid".into(), Value::Bytes(self.xid.to_vec())),
            ("chain".into(), list(&self.chain)),
            ("other".into(), list(&self.other)),
            ("head".into(), Value::Bytes(self.head.to_vec())),
        ];
        if let Some(doc) = &self.document {
            map.push(("document".into(), Value::Bytes(doc.clone())));
        }
        Value::Map(map).to_bytes()
    }

    pub(crate) fn from_bytes(data: &[u8]) -> Option<Self> {
        let v = Value::canonical(data)?;
        if !v.only(&["format", "xid", "chain", "other", "head", "document"])
            || v.field("format")?.text()? != FORMAT
        {
            return None;
        }
        let list = |key: &str| -> Option<Vec<Signed>> {
            v.field(key)?.array()?.iter().map(Signed::from_value).collect()
        };
        Some(Self {
            xid: v.field("xid")?.bytes()?.try_into().ok()?,
            chain: list("chain")?,
            other: list("other")?,
            head: v.field("head")?.bytes()?.try_into().ok()?,
            document: match v.field("document") {
                Some(d) => Some(d.bytes()?.to_vec()),
                None => None,
            },
        })
    }
}

#[cfg(test)]
pub(crate) fn post_body(entry: &Signed, document: Option<&[u8]>) -> Vec<u8> {
    let mut map = vec![("entry".into(), entry.value())];
    if let Some(doc) = document {
        map.push(("document".into(), Value::Bytes(doc.to_vec())));
    }
    Value::Map(map).to_bytes()
}

fn read_post(data: &[u8]) -> Option<(Signed, Option<Vec<u8>>)> {
    let v = Value::canonical(data)?;
    if !v.only(&["entry", "document"]) {
        return None;
    }
    let entry = Signed::from_value(v.field("entry")?)?;
    let document = match v.field("document") {
        Some(d) => Some(d.bytes()?.to_vec()),
        None => None,
    };
    Some((entry, document))
}

#[cfg(test)]
pub(crate) fn sync_body(tkt: &[u8; 16], transcript: &[u8], sig: &[u8], chain: &[Signed]) -> Vec<u8> {
    Value::Map(vec![
        ("tkt".into(), Value::Bytes(tkt.to_vec())),
        ("transcript".into(), Value::Bytes(transcript.to_vec())),
        ("sig".into(), Value::Bytes(sig.to_vec())),
        (
            "chain".into(),
            Value::Array(chain.iter().map(Signed::value).collect()),
        ),
    ])
    .to_bytes()
}

struct SyncRequest {
    tkt: [u8; 16],
    transcript: Vec<u8>,
    sig: Vec<u8>,
    chain: Vec<Signed>,
}

fn read_sync(data: &[u8]) -> Option<SyncRequest> {
    let v = Value::canonical(data)?;
    if !v.only(&["tkt", "transcript", "sig", "chain"]) {
        return None;
    }
    let chain: Vec<Signed> = v
        .field("chain")?
        .array()?
        .iter()
        .map(Signed::from_value)
        .collect::<Option<_>>()?;
    Some(SyncRequest {
        tkt: v.field("tkt")?.bytes()?.try_into().ok()?,
        transcript: v.field("transcript")?.bytes()?.to_vec(),
        sig: v.field("sig")?.bytes()?.to_vec(),
        chain,
    })
}

fn result_bytes(outcome: &str, have: Option<&HeadStatus>, document: Option<&str>) -> Vec<u8> {
    let mut map = vec![("outcome".into(), Value::Text(outcome.into()))];
    if let Some(head) = have {
        let mut inner = vec![("seq".into(), Value::Uint(head.head_seq))];
        if let Some(digest) = head.head_digest {
            inner.push(("digest".into(), Value::Bytes(digest.to_vec())));
        }
        map.push(("have".into(), Value::Map(inner)));
    }
    if let Some(doc) = document {
        map.push(("document".into(), Value::Text(doc.into())));
    }
    Value::Map(map).to_bytes()
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------
// Limits (design section 5). Defaults an operator may change.
// ---------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Limits {
    pub post_body: usize,
    pub seed_body: usize,
    pub seed_records: usize,
    /// Writes for one source: tokens a window, and the burst.
    pub writes: (f64, f64, Duration),
    /// Seeds and issuer-syncs for one source.
    pub seeds: (f64, f64, Duration),
    pub reads: (f64, f64, Duration),
    pub writes_in_flight: usize,
    pub reads_in_flight: usize,
    pub trial_workers: usize,
    pub trial_queue: usize,
    pub ingest_workers: usize,
    pub ingest_queue: usize,
    pub seed_queue: usize,
    pub queue_wait: Duration,
    pub heavy_replay: Duration,
    pub heavy_records: u64,
    pub spacing_min: Duration,
    pub spacing_factor: u32,
    /// Evidence for one XID: tokens a window, and the burst.
    pub evidence: (f64, f64, Duration),
    pub evidence_held: u64,
    pub evidence_host: (f64, f64, Duration),
    pub new_xids: (f64, f64, Duration),
    pub native_xids: u64,
    pub cache_states: usize,
    pub cache_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        let minute = Duration::from_secs(60);
        let hour = Duration::from_secs(3_600);
        Self {
            post_body: 94_208,
            seed_body: 16 * 1024 * 1024,
            seed_records: 1_024,
            writes: (30.0, 10.0, minute),
            seeds: (6.0, 2.0, hour),
            reads: (120.0, 120.0, minute),
            writes_in_flight: 32,
            reads_in_flight: 16,
            trial_workers: 2,
            trial_queue: 16,
            ingest_workers: 2,
            ingest_queue: 8,
            seed_queue: 4,
            queue_wait: Duration::from_secs(10),
            heavy_replay: Duration::from_millis(250),
            heavy_records: 32,
            spacing_min: Duration::from_millis(250),
            spacing_factor: 20,
            evidence: (12.0, 4.0, hour),
            evidence_held: 64,
            evidence_host: (600.0, 600.0, hour),
            new_xids: (120.0, 20.0, hour),
            native_xids: 10_000,
            cache_states: 1_024,
            cache_bytes: 256 * 1024 * 1024,
        }
    }
}

pub const LIMITS_ENV: &str = "IDENTIKEY_NATIVE_HISTORY_LIMITS";

/// Every limit an operator may set, with the lowest and the highest
/// value the host starts with. A value outside its range stops the boot.
/// The ranges are this host's and are not part of the wire. A lowest
/// value of 0 is given only where 0 closes the host to that work (no
/// evidence kept, no new identity, nothing cached); no 0 removes a bound.
pub const LIMIT_RANGES: &[(&str, u64, u64)] = &[
    ("post_body", 1_024, 1_048_576),
    ("seed_body", 1_024, 268_435_456),
    ("seed_records", 1, 16_384),
    ("writes_per_minute", 1, 6_000),
    ("writes_burst", 1, 1_000),
    ("seeds_per_hour", 1, 3_600),
    ("seeds_burst", 1, 100),
    ("reads_per_minute", 1, 60_000),
    ("writes_in_flight", 1, 256),
    ("reads_in_flight", 1, 1_024),
    ("trial_workers", 1, 64),
    ("trial_queue", 1, 1_024),
    ("ingest_workers", 1, 64),
    ("ingest_queue", 1, 1_024),
    ("seed_queue", 1, 64),
    ("queue_wait_ms", 100, 60_000),
    ("heavy_replay_ms", 1, 10_000),
    ("heavy_records", 1, 4_096),
    ("spacing_min_ms", 10, 3_600_000),
    ("spacing_factor", 0, 1_000),
    ("evidence_per_hour", 1, 3_600),
    ("evidence_burst", 1, 1_000),
    ("evidence_held", 0, 1_024),
    ("evidence_host_per_hour", 1, 1_000_000),
    ("new_xids_per_hour", 1, 100_000),
    ("new_xids_burst", 1, 10_000),
    ("native_xids", 0, 10_000_000),
    ("cache_states", 0, 1_000_000),
    ("cache_mib", 0, 16_384),
];

/// The most request bodies in flight may hold together: the writes in
/// flight times the seed body.
pub const MAX_BODY_BYTES_IN_FLIGHT: u64 = 8 * 1024 * 1024 * 1024;

/// The longest the host makes one identity wait between two writes.
pub const MAX_SPACING: Duration = Duration::from_secs(3_600);

impl Limits {
    /// The defaults, changed by `name=value` pairs separated by commas
    /// (design section 5: every value is a default an operator may
    /// change). The boot stops on an empty setting, an unknown or
    /// repeated name, a value that is not a whole number, a value outside
    /// `LIMIT_RANGES`, and a combination `check` refuses.
    pub fn from_spec(spec: Option<&str>) -> Result<Self, BoxError> {
        let mut limits = Self::default();
        let Some(spec) = spec else {
            return Ok(limits);
        };
        let minute = Duration::from_secs(60);
        let hour = Duration::from_secs(3_600);
        let mut seen: Vec<&str> = Vec::new();
        for pair in spec.split(',') {
            let (name, value) = pair
                .split_once('=')
                .ok_or_else(|| format!("{LIMITS_ENV}: `{pair}` is not name=value"))?;
            let Some((_, low, high)) = LIMIT_RANGES.iter().find(|(known, _, _)| *known == name) else {
                return Err(format!("{LIMITS_ENV}: unknown limit `{name}`").into());
            };
            if seen.contains(&name) {
                return Err(format!("{LIMITS_ENV}: `{name}` is set twice").into());
            }
            seen.push(name);
            // Digits only: no sign, no space, nothing a parser would repair.
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("{LIMITS_ENV}: `{name}` needs a whole number").into());
            }
            let n: u64 = value
                .parse()
                .map_err(|_| format!("{LIMITS_ENV}: `{name}` must be from {low} to {high}"))?;
            if n < *low || n > *high {
                return Err(format!("{LIMITS_ENV}: `{name}` must be from {low} to {high}").into());
            }
            // Every range fits in 32 bits, so none of these can truncate.
            let size = usize::try_from(n).map_err(|_| format!("{LIMITS_ENV}: `{name}` is too large"))?;
            let small = u32::try_from(n).map_err(|_| format!("{LIMITS_ENV}: `{name}` is too large"))?;
            let rate = f64::from(small);
            let ms = Duration::from_millis(n);
            match name {
                "post_body" => limits.post_body = size,
                "seed_body" => limits.seed_body = size,
                "seed_records" => limits.seed_records = size,
                "writes_per_minute" => limits.writes = (rate, limits.writes.1, minute),
                "writes_burst" => limits.writes.1 = rate,
                "seeds_per_hour" => limits.seeds = (rate, limits.seeds.1, hour),
                "seeds_burst" => limits.seeds.1 = rate,
                "reads_per_minute" => limits.reads = (rate, rate, minute),
                "writes_in_flight" => limits.writes_in_flight = size,
                "reads_in_flight" => limits.reads_in_flight = size,
                "trial_workers" => limits.trial_workers = size,
                "trial_queue" => limits.trial_queue = size,
                "ingest_workers" => limits.ingest_workers = size,
                "ingest_queue" => limits.ingest_queue = size,
                "seed_queue" => limits.seed_queue = size,
                "queue_wait_ms" => limits.queue_wait = ms,
                "heavy_replay_ms" => limits.heavy_replay = ms,
                "heavy_records" => limits.heavy_records = n,
                "spacing_min_ms" => limits.spacing_min = ms,
                "spacing_factor" => limits.spacing_factor = small,
                "evidence_per_hour" => limits.evidence = (rate, limits.evidence.1, hour),
                "evidence_burst" => limits.evidence.1 = rate,
                "evidence_held" => limits.evidence_held = n,
                "evidence_host_per_hour" => limits.evidence_host = (rate, rate, hour),
                "new_xids_per_hour" => limits.new_xids = (rate, limits.new_xids.1, hour),
                "new_xids_burst" => limits.new_xids.1 = rate,
                "native_xids" => limits.native_xids = n,
                "cache_states" => limits.cache_states = size,
                "cache_mib" => {
                    limits.cache_bytes = size
                        .checked_mul(1024 * 1024)
                        .ok_or_else(|| format!("{LIMITS_ENV}: `{name}` is too large for this machine"))?;
                }
                _ => return Err(format!("{LIMITS_ENV}: unknown limit `{name}`").into()),
            }
        }
        limits.check()?;
        Ok(limits)
    }

    /// What must hold between limits, whichever of them were set. Each
    /// rule keeps a bound from being emptied by another setting.
    pub fn check(&self) -> Result<(), BoxError> {
        let refuse = |why: &str| -> Result<(), BoxError> { Err(format!("{LIMITS_ENV}: {why}").into()) };
        // Pacing never reaches zero, whatever the factor is.
        if self.spacing_min < Duration::from_millis(10) {
            return refuse("`spacing_min_ms` must be at least 10: two writes to one identity are always spaced");
        }
        if self.spacing_min > MAX_SPACING {
            return refuse("`spacing_min_ms` is over an hour");
        }
        if self.seed_body < self.post_body {
            return refuse("`seed_body` must not be under `post_body`");
        }
        let held = (self.writes_in_flight as u64).checked_mul(self.seed_body as u64);
        if held.is_none_or(|bytes| bytes > MAX_BODY_BYTES_IN_FLIGHT) {
            return refuse("`writes_in_flight` times `seed_body` is over 8 GiB of request bodies in memory");
        }
        // A burst over the rate would let the first window through unrated.
        for (rate, burst, burst_name, rate_name) in [
            (self.writes.0, self.writes.1, "writes_burst", "writes_per_minute"),
            (self.seeds.0, self.seeds.1, "seeds_burst", "seeds_per_hour"),
            (self.evidence.0, self.evidence.1, "evidence_burst", "evidence_per_hour"),
            (self.new_xids.0, self.new_xids.1, "new_xids_burst", "new_xids_per_hour"),
        ] {
            if burst > rate {
                return Err(format!("{LIMITS_ENV}: `{burst_name}` must not be over `{rate_name}`").into());
            }
        }
        if self.evidence.0 > self.evidence_host.0 {
            return refuse("`evidence_per_hour` must not be over `evidence_host_per_hour`");
        }
        Ok(())
    }

    /// The wait before the next write to an identity, after a store call
    /// that took `took`: the minimum, or the factor times `took` when that
    /// is longer, and never over an hour. No step of it can overflow.
    pub(crate) fn spacing_after(&self, took: Duration) -> Duration {
        took.checked_mul(self.spacing_factor)
            .unwrap_or(MAX_SPACING)
            .max(self.spacing_min)
            .min(MAX_SPACING)
    }

    pub fn from_env() -> Result<Self, BoxError> {
        Self::from_spec(setting(LIMITS_ENV)?.as_deref())
    }
}

struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Bucket {
    fn full(burst: f64) -> Self {
        Self {
            tokens: burst,
            at: Instant::now(),
        }
    }

    /// Takes one token, or says how long until there is one.
    fn take(&mut self, (rate, burst, window): (f64, f64, Duration)) -> Result<(), Duration> {
        let now = Instant::now();
        let per_sec = rate / window.as_secs_f64().max(0.001);
        self.tokens = (self.tokens + now.duration_since(self.at).as_secs_f64() * per_sec).min(burst);
        self.at = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            return Ok(());
        }
        if per_sec <= 0.0 {
            return Err(window);
        }
        Err(Duration::from_secs_f64((1.0 - self.tokens) / per_sec))
    }
}

struct SourceBuckets {
    writes: Bucket,
    seeds: Bucket,
    reads: Bucket,
    seen: Instant,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Read,
    Write,
    Seed,
}

struct Pool {
    workers: Arc<Semaphore>,
    heavy: Arc<Semaphore>,
    waiting: [AtomicUsize; 2],
    queue: usize,
}

impl Pool {
    fn new(workers: usize, queue: usize) -> Self {
        Self {
            workers: Arc::new(Semaphore::new(workers)),
            heavy: Arc::new(Semaphore::new(1)),
            waiting: [AtomicUsize::new(0), AtomicUsize::new(0)],
            queue,
        }
    }

    /// Waits for a worker, at most `wait`, behind at most `queue` others
    /// of the same class. Heavy work holds the one heavy slot as well, so
    /// it never takes more than one worker of the pool.
    async fn enter(&self, heavy: bool, wait: Duration) -> Option<Slot> {
        let class = usize::from(heavy);
        let waiting = self.waiting.get(class)?;
        if waiting.fetch_add(1, Ordering::SeqCst) >= self.queue {
            waiting.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        let got = tokio::time::timeout(wait, async {
            let heavy_slot = if heavy {
                Some(Arc::clone(&self.heavy).acquire_owned().await.ok()?)
            } else {
                None
            };
            let worker = Arc::clone(&self.workers).acquire_owned().await.ok()?;
            Some(Slot {
                _worker: worker,
                _heavy: heavy_slot,
            })
        })
        .await;
        waiting.fetch_sub(1, Ordering::SeqCst);
        got.ok().flatten()
    }
}

struct Slot {
    _worker: OwnedSemaphorePermit,
    _heavy: Option<OwnedSemaphorePermit>,
}

struct Cached {
    state: NativeState,
    head: HeadStatus,
    /// Twice the record and signature bytes the state was built from. An
    /// estimate of what the entry holds, used to decide what to drop. It
    /// is not a measured bound on the memory of the process.
    bytes: usize,
    tick: u64,
}

#[derive(Default)]
struct Cache {
    entries: HashMap<[u8; 32], Cached>,
    tick: u64,
}

impl Cache {
    fn get(&mut self, xid: &[u8; 32], head: &HeadStatus) -> Option<NativeState> {
        self.tick += 1;
        let tick = self.tick;
        match self.entries.get_mut(xid) {
            Some(entry) if entry.head == *head => {
                entry.tick = tick;
                Some(entry.state.clone())
            }
            Some(_) => {
                self.entries.remove(xid);
                None
            }
            None => None,
        }
    }

    fn put(&mut self, xid: [u8; 32], state: NativeState, head: HeadStatus, bytes: usize, limits: &Limits) {
        self.tick += 1;
        self.entries.insert(
            xid,
            Cached {
                state,
                head,
                bytes,
                tick: self.tick,
            },
        );
        loop {
            let total: usize = self.entries.values().map(|e| e.bytes).sum();
            if self.entries.len() <= limits.cache_states && total <= limits.cache_bytes {
                break;
            }
            let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.tick)
                .map(|(k, _)| *k)
            else {
                break;
            };
            self.entries.remove(&oldest);
        }
    }
}

#[derive(Clone, Copy)]
struct Pace {
    next: Instant,
    replay: Option<Duration>,
    /// Tests only: how long the last store call took, and the wait set
    /// after it. Nothing in the host reads them.
    #[cfg(test)]
    took: Duration,
    #[cfg(test)]
    spacing: Duration,
}

/// A count that only tests read. Outside tests it holds nothing and
/// `add` does nothing, so the host pays for no counter it never reads.
#[derive(Default)]
struct Tally(#[cfg(test)] AtomicU64);

impl Tally {
    fn add(&self, _n: u64) {
        #[cfg(test)]
        self.0.fetch_add(_n, Ordering::SeqCst);
    }

    #[cfg(test)]
    fn get(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Tests only: a barrier inside the store call of chosen identities. A
/// call for one of them says it has arrived and waits to be let through,
/// at most `StoreGate::LONGEST`.
#[cfg(test)]
pub(crate) struct StoreGate {
    pub xids: Vec<[u8; 32]>,
    pub arrived: Arc<Semaphore>,
    pub release: Arc<Semaphore>,
}

#[cfg(test)]
impl StoreGate {
    pub const LONGEST: Duration = Duration::from_secs(30);
}

// ---------------------------------------------------------------------
// Issuer-sync's ticket proof (design 4.6 steps 2 to 4)
// ---------------------------------------------------------------------

/// What issuer-sync hands to the approval module.
pub struct ProofRequest {
    pub tkt: [u8; 16],
    pub app_secret: Vec<u8>,
    pub transcript: Vec<u8>,
    pub sig: Vec<u8>,
    pub now: u64,
}

/// What the approval module answers when the secret is the ticket's, the
/// ticket and its request are `attached` and not past `exp`, every field
/// the provider fixed equals the stored request, the transcript's XID is
/// the ticket's, and the signature verifies under the transcript's key.
#[derive(Clone, Debug)]
pub struct SyncProof {
    pub xid: [u8; 32],
    pub ast: [u8; 32],
    pub key_alg: String,
    pub key: Vec<u8>,
}

/// Steps 2 to 4 of design 4.6 live in `native_approval.rs`, which is the
/// quf.8 lane's file. This module does not copy them. It takes them as
/// one function, so the alone mode (which mounts no approval route) passes
/// none and answers 404 on issuer-sync.
pub type TicketProof =
    Arc<dyn Fn(ProofRequest) -> Pin<Box<dyn Future<Output = Option<SyncProof>> + Send>> + Send + Sync>;

/// The proof the OP uses: `native_approval::sync_proof` over its pool.
pub fn approval_proof(pool: sqlx::PgPool, issuer: String) -> TicketProof {
    Arc::new(move |request: ProofRequest| {
        let pool = pool.clone();
        let issuer = issuer.clone();
        Box::pin(async move {
            let proved = crate::native_approval::sync_proof(
                &pool,
                &issuer,
                &request.tkt,
                &request.app_secret,
                &request.transcript,
                &request.sig,
                request.now,
            )
            .await?;
            Some(SyncProof {
                xid: proved.xid,
                ast: proved.authority_state.as_slice().try_into().ok()?,
                key_alg: proved.key_alg,
                key: proved.key_bytes,
            })
        })
    })
}

// ---------------------------------------------------------------------
// The host
// ---------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Config {
    /// The host's own base, already in the compared form.
    pub base: Option<String>,
    pub classical_sound: bool,
}

impl Config {
    pub fn from_values(base: Option<&str>, sound: Option<&str>) -> Result<Self, BoxError> {
        // A set value is used as written. Empty, padded and invalid values
        // stop the boot: a host that silently served nothing, or served
        // under a base nobody meant, would be found out by its users.
        let base = match base {
            Some(raw) => Some(
                declared_uri(raw)
                    .map_err(|why| format!("{BASE_ENV} is not a valid declared host ({why})"))?,
            ),
            None => None,
        };
        let classical_sound = match sound {
            None | Some("1") | Some("true") => true,
            Some("0") | Some("false") => false,
            Some(_) => return Err(format!("{SOUND_ENV} must be true or false").into()),
        };
        Ok(Self {
            base,
            classical_sound,
        })
    }

    pub fn from_env() -> Result<Self, BoxError> {
        Self::from_values(setting(BASE_ENV)?.as_deref(), setting(SOUND_ENV)?.as_deref())
    }
}

struct Inner {
    store: NativeAuthority,
    config: Config,
    limits: Limits,
    proof: Option<TicketProof>,
    declared: Mutex<HashSet<[u8; 32]>>,
    sources: Mutex<HashMap<IpAddr, SourceBuckets>>,
    writes: Arc<Semaphore>,
    reads: Arc<Semaphore>,
    trial: Pool,
    ingest: Pool,
    seed: Pool,
    busy: Arc<Mutex<HashSet<[u8; 32]>>>,
    pace: Mutex<HashMap<[u8; 32], Pace>>,
    evidence: Mutex<HashMap<[u8; 32], Bucket>>,
    evidence_host: Mutex<Bucket>,
    new_xids: Mutex<Bucket>,
    cache: Mutex<Cache>,
    synced: Mutex<HashMap<[u8; 16], u64>>,
    now_override: AtomicU64,
    /// Counts only tests read (`Tally` is empty outside tests). They are
    /// counts of calls, not of signatures:
    /// - `ingests`: calls to the authority store's ingest, one for a
    ///   record and one for a whole issuer-sync run. The store's own
    ///   replay under its lock is inside that call and is not counted.
    /// - `proof_calls`: times issuer-sync asked the approval module for a
    ///   ticket proof. A call that fails at the ticket (a wrong secret)
    ///   verifies no signature and is still one call.
    /// - `verifier_attempts`: records this module handed to the record
    ///   verifier: a seed's or a sync's chain record by record, a lone
    ///   genesis on POST, a trial candidate, and, for a trial replay, the
    ///   whole stored history counted before the replay starts, also when
    ///   the replay stops early. One record can carry several signatures.
    ingests: Tally,
    proof_calls: Tally,
    verifier_attempts: Arc<Tally>,
    #[cfg(test)]
    lines: Mutex<Vec<String>>,
    /// Test hooks: a store call made this much slower, and a record cap
    /// for issuer-sync that a test can lift between two requests.
    #[cfg(test)]
    ingest_delay: Mutex<Duration>,
    #[cfg(test)]
    sync_records: AtomicU64,
    #[cfg(test)]
    store_gate: Mutex<Option<StoreGate>>,
    /// Tests only: stage 5 of a POST ignores the heavy class. A test turns
    /// it on to show that its fairness checks then fail.
    #[cfg(test)]
    ignore_heavy_ingest: std::sync::atomic::AtomicBool,
}

#[derive(Clone)]
pub struct NativeHistory {
    inner: Arc<Inner>,
}

struct XidGuard {
    set: Arc<Mutex<HashSet<[u8; 32]>>>,
    xid: [u8; 32],
}

impl Drop for XidGuard {
    fn drop(&mut self) {
        if let Ok(mut set) = self.set.lock() {
            set.remove(&self.xid);
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn cbor(status: StatusCode, body: Vec<u8>, retry: Option<Duration>) -> Response {
    let mut response = (status, body).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/cbor"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some(wait) = retry {
        let secs = wait.as_secs_f64().ceil().max(1.0) as u64;
        if let Ok(value) = HeaderValue::from_str(&secs.to_string()) {
            headers.insert(header::RETRY_AFTER, value);
        }
    }
    response
}

fn empty(status: StatusCode, retry: Option<Duration>) -> Response {
    let mut response = status.into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some(wait) = retry {
        let secs = wait.as_secs_f64().ceil().max(1.0) as u64;
        if let Ok(value) = HeaderValue::from_str(&secs.to_string()) {
            headers.insert(header::RETRY_AFTER, value);
        }
    }
    response
}

fn plain(status: StatusCode, outcome: &str, retry: Option<Duration>) -> Response {
    cbor(status, result_bytes(outcome, None, None), retry)
}

/// The HTTP status of a result outcome (standard section 5).
fn status_of(outcome: &str) -> StatusCode {
    match outcome {
        "accepted" | "superseded" | "conflict" | "retained" | "duplicate" | "seeded" | "synced" => {
            StatusCode::OK
        }
        "refused:xid-busy" | "refused:rate" => StatusCode::TOO_MANY_REQUESTS,
        "refused:busy" | "refused:host-full" => StatusCode::SERVICE_UNAVAILABLE,
        o if o.starts_with("rejected:") => StatusCode::UNPROCESSABLE_ENTITY,
        _ => StatusCode::CONFLICT,
    }
}

/// Only this module's own words reach a log line or an answer.
fn safe_outcome(text: &str) -> String {
    if text.len() <= 64
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b':' || b == b'-')
    {
        text.to_string()
    } else {
        "rejected:other".into()
    }
}

/// The store's word for an outcome, as this service answers it. The host
/// gives its own refusal for `unlinked` and `pin-required`.
fn wire_outcome(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Unlinked => "refused:not-linked".into(),
        Outcome::Rejected(r) if r == "pin-required" => "refused:not-linked".into(),
        other => safe_outcome(&other.wire()),
    }
}

fn verdict_outcome(verdict: &str) -> String {
    match verdict {
        "unlinked" | "rejected:pin-required" => "refused:not-linked".into(),
        other => safe_outcome(other),
    }
}

/// Replays what the store holds, as the store's own replay does. `None`
/// when it does not replay to the given head: the history moved between
/// the two reads, or the register is damaged. Either way the caller
/// answers busy and the store decides on its own replay.
fn build_state(history: &PublicHistory, head: &HeadStatus, attempts: &Tally) -> Option<NativeState> {
    // The whole history, counted before the replay: an early stop is not
    // subtracted.
    attempts.add((history.chain.len() + history.evidence.len() + usize::from(history.handoff.is_some())) as u64);
    let mut state = match history.pin {
        Some((seq, digest)) => NativeState::with_pin(seq, digest),
        None => NativeState::new(),
    };
    let mut rest: &[_] = &history.chain;
    if let Some((pin_seq, _)) = history.pin {
        if history.head_seq >= pin_seq {
            let take = usize::try_from(pin_seq).ok()?;
            let prefix: Vec<(&[u8], &[RawSig])> = history
                .chain
                .get(..take)?
                .iter()
                .map(|r| (r.unsigned.as_slice(), r.sigs.as_slice()))
                .collect();
            if state.observe_pinned_run(&prefix, true) != "accepted" {
                return None;
            }
            rest = history.chain.get(take..)?;
        } else if !history.chain.is_empty() {
            return None;
        }
    }
    for rec in rest {
        if state.observe(&rec.unsigned, &rec.sigs, true) != "accepted" {
            return None;
        }
    }
    if let Some(rec) = &history.handoff {
        if state.observe(&rec.unsigned, &rec.sigs, true) != "superseded" {
            return None;
        }
    }
    for rec in &history.evidence {
        let verdict = state.observe(&rec.unsigned, &rec.sigs, true);
        if verdict != "conflict" && verdict != "retained" {
            return None;
        }
    }
    let summary = state.summary(true);
    let digest = head.head_digest.map(|d| hex(&d));
    (summary.head_seq == head.head_seq
        && summary.head_digest == digest
        && summary.evidence.len() as u64 == head.evidence_count
        && summary.handoff == head.handoff_digest.map(|d| hex(&d)))
    .then_some(state)
}

fn history_bytes(history: &PublicHistory) -> usize {
    history
        .chain
        .iter()
        .chain(history.handoff.iter())
        .chain(history.evidence.iter())
        .map(|r| r.unsigned.len() + r.sigs.iter().map(|s| s.sig.len()).sum::<usize>())
        .sum::<usize>()
        * 2
}

/// Whether the record lists `(alg, key)` as an operational entry with
/// `auth` whose window contains `now` (design 4.6 step 5).
fn lists_auth_key(record: &Value, alg: &str, key: &[u8], now: u64) -> bool {
    let Some(entries) = record.field("operational").and_then(Value::array) else {
        return false;
    };
    entries.iter().any(|entry| {
        entry.field("alg").and_then(Value::text) == Some(alg)
            && entry.field("key").and_then(Value::bytes) == Some(key)
            && entry
                .field("privileges")
                .and_then(Value::array)
                .is_some_and(|p| p.iter().any(|v| v.text() == Some("auth")))
            && entry
                .field("not_before")
                .is_none_or(|t| t.uint().is_some_and(|t| t <= now))
            && entry
                .field("not_after")
                .is_none_or(|t| t.uint().is_some_and(|t| now < t))
    })
}

enum Checked {
    Ok(NativeState),
    Refused(String),
}

/// Verifies a chain from an empty state. Every record must be `accepted`.
fn verify_chain(chain: &[Signed], classical_sound: bool, attempts: &Tally) -> Checked {
    let mut state = NativeState::new();
    for rec in chain {
        attempts.add(1);
        let verdict = state.observe(&rec.record, &rec.sigs, classical_sound);
        if verdict != "accepted" {
            return Checked::Refused(if verdict.starts_with("rejected:") {
                safe_outcome(&verdict)
            } else {
                safe_outcome(&format!("rejected:{verdict}"))
            });
        }
    }
    Checked::Ok(state)
}

impl NativeHistory {
    /// Loads the markers of this host's base. Nothing else is read at boot.
    pub async fn boot(
        pool: sqlx::PgPool,
        config: Config,
        limits: Limits,
        proof: Option<TicketProof>,
    ) -> Result<Self, BoxError> {
        // A count a semaphore cannot hold is a configuration error, not a
        // panic at boot.
        for count in [
            limits.writes_in_flight,
            limits.reads_in_flight,
            limits.trial_workers,
            limits.ingest_workers,
        ] {
            if count > Semaphore::MAX_PERMITS {
                return Err(format!("{LIMITS_ENV}: a count is too large to run").into());
            }
        }
        let store = NativeAuthority::new(pool);
        // Only the markers proved for this base. A host started under
        // another base serves none of the old ones.
        let declared: HashSet<[u8; 32]> = match &config.base {
            Some(base) => store.declared(base).await?.into_iter().collect(),
            None => HashSet::new(),
        };
        Ok(Self {
            inner: Arc::new(Inner {
                store,
                writes: Arc::new(Semaphore::new(limits.writes_in_flight)),
                reads: Arc::new(Semaphore::new(limits.reads_in_flight)),
                trial: Pool::new(limits.trial_workers, limits.trial_queue),
                ingest: Pool::new(limits.ingest_workers, limits.ingest_queue),
                seed: Pool::new(1, limits.seed_queue),
                evidence_host: Mutex::new(Bucket::full(limits.evidence_host.1)),
                new_xids: Mutex::new(Bucket::full(limits.new_xids.1)),
                config,
                limits,
                proof,
                declared: Mutex::new(declared),
                sources: Mutex::new(HashMap::new()),
                busy: Arc::new(Mutex::new(HashSet::new())),
                pace: Mutex::new(HashMap::new()),
                evidence: Mutex::new(HashMap::new()),
                cache: Mutex::new(Cache::default()),
                synced: Mutex::new(HashMap::new()),
                now_override: AtomicU64::new(0),
                ingests: Tally::default(),
                proof_calls: Tally::default(),
                verifier_attempts: Arc::new(Tally::default()),
                #[cfg(test)]
                lines: Mutex::new(Vec::new()),
                #[cfg(test)]
                ingest_delay: Mutex::new(Duration::ZERO),
                #[cfg(test)]
                sync_records: AtomicU64::new(0),
                #[cfg(test)]
                store_gate: Mutex::new(None),
                #[cfg(test)]
                ignore_heavy_ingest: std::sync::atomic::AtomicBool::new(false),
            }),
        })
    }

    pub fn router(self) -> Router {
        Router::new()
            .route("/native-history/v1", get(describe))
            .route("/native-history/v1/issuer-sync", any(issuer_sync))
            .route("/native-history/v1/{xid}", get(read_bundle).put(seed))
            .route("/native-history/v1/{xid}/records", post(post_record))
            .layer(DefaultBodyLimit::disable())
            .with_state(self)
    }

    fn now(&self) -> u64 {
        let forced = self.inner.now_override.load(Ordering::Relaxed);
        if forced != 0 {
            return forced;
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn serves(&self, xid: &[u8; 32]) -> bool {
        lock(&self.inner.declared).contains(xid)
    }

    /// One line: a route, an outcome, and for a served XID what it was
    /// about. No source address is ever passed to this function.
    fn note(&self, route: &'static str, outcome: &str, about: Option<(&[u8; 32], u64, Option<[u8; 32]>)>) {
        let line = match about {
            Some((xid, seq, digest)) => format!(
                "native-history {route} outcome={} xid={} seq={seq} digest={}",
                safe_outcome(outcome),
                Xid::from_bytes(*xid),
                digest.map(|d| hex(&d)).unwrap_or_default(),
            ),
            None => format!("native-history {route} outcome={}", safe_outcome(outcome)),
        };
        tracing::info!("{line}");
        #[cfg(test)]
        lock(&self.inner.lines).push(line);
    }

    /// Stage 0. The source is the socket peer and nothing else.
    fn admit(&self, peer: SocketAddr, class: Class) -> Result<OwnedSemaphorePermit, Response> {
        let limits = &self.inner.limits;
        let refuse = |status: StatusCode, outcome: &str, wait: Duration| {
            if class == Class::Read {
                empty(status, Some(wait))
            } else {
                plain(status, outcome, Some(wait))
            }
        };
        {
            let mut sources = lock(&self.inner.sources);
            if sources.len() > 16_384 {
                let cutoff = Duration::from_secs(3_600);
                sources.retain(|_, b| b.seen.elapsed() < cutoff);
            }
            let buckets = sources.entry(peer.ip()).or_insert_with(|| SourceBuckets {
                writes: Bucket::full(limits.writes.1),
                seeds: Bucket::full(limits.seeds.1),
                reads: Bucket::full(limits.reads.1),
                seen: Instant::now(),
            });
            buckets.seen = Instant::now();
            let taken = match class {
                Class::Read => buckets.reads.take(limits.reads),
                Class::Write => buckets.writes.take(limits.writes),
                Class::Seed => buckets
                    .writes
                    .take(limits.writes)
                    .and_then(|()| buckets.seeds.take(limits.seeds)),
            };
            if let Err(wait) = taken {
                return Err(refuse(StatusCode::TOO_MANY_REQUESTS, "refused:rate", wait));
            }
        }
        let pool = if class == Class::Read {
            &self.inner.reads
        } else {
            &self.inner.writes
        };
        Arc::clone(pool).try_acquire_owned().map_err(|_| {
            refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "refused:busy",
                Duration::from_secs(1),
            )
        })
    }

    fn guard(&self, xid: [u8; 32]) -> Option<XidGuard> {
        lock(&self.inner.busy).insert(xid).then(|| XidGuard {
            set: Arc::clone(&self.inner.busy),
            xid,
        })
    }

    fn heavy(&self, xid: &[u8; 32], head: &HeadStatus) -> bool {
        match lock(&self.inner.pace).get(xid).and_then(|p| p.replay) {
            Some(replay) => replay > self.inner.limits.heavy_replay,
            None => head.head_seq + head.evidence_count > self.inner.limits.heavy_records,
        }
    }

    /// Nothing outside tests. Inside the time the pacing measures, and
    /// while the request holds its worker, a test makes the store call
    /// slower, or holds it at a barrier until the test lets it through.
    async fn slow_store(&self, _xid: &[u8; 32]) {
        #[cfg(test)]
        {
            let delay = *lock(&self.inner.ingest_delay);
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let gate = lock(&self.inner.store_gate)
                .as_ref()
                .filter(|g| g.xids.contains(_xid))
                .map(|g| (Arc::clone(&g.arrived), Arc::clone(&g.release)));
            if let Some((arrived, release)) = gate {
                arrived.add_permits(1);
                if let Ok(Ok(permit)) = tokio::time::timeout(StoreGate::LONGEST, release.acquire_owned()).await {
                    permit.forget();
                }
            }
        }
    }

    async fn ingest(
        &self,
        xid: &[u8; 32],
        rec: &Signed,
    ) -> Result<identikey_keys::native_authority::Ingested, StoreError> {
        self.inner.ingests.add(1);
        self.slow_store(xid).await;
        self.inner
            .store
            .ingest_candidate(&rec.record, &rec.sigs, self.inner.config.classical_sound, None)
            .await
    }

    /// The document path of design 4.1 and the marker of 4.3, after the
    /// record or records of the request have been handled.
    async fn keep_document(&self, xid: &[u8; 32], seq: u64, bytes: &[u8]) -> Result<&'static str, StoreError> {
        if bytes.len() > MAX_DOCUMENT {
            return Ok("refused:too-large");
        }
        let Some(record) = self.inner.store.chain_record(xid, seq).await? else {
            return Ok("refused:not-committed");
        };
        let digest = sha256(bytes);
        if committed_document(&record.unsigned) != Some(digest) {
            return Ok("refused:not-committed");
        }
        if document_projection(xid, Some(&digest), bytes).is_err() {
            return Ok("refused:not-a-document");
        }
        let put = self.inner.store.put_document(xid, seq, bytes).await?;
        let word = match put {
            DocumentPut::Stored => "stored",
            DocumentPut::Held => "held",
            DocumentPut::NotCommitted => return Ok("refused:not-committed"),
        };
        if let Some(base) = &self.inner.config.base {
            if document_names(bytes, base) {
                self.inner.store.declare(xid, base).await?;
                lock(&self.inner.declared).insert(*xid);
            }
        }
        Ok(word)
    }
}

fn fail(err: &StoreError) -> Response {
    match err {
        StoreError::Busy => plain(
            StatusCode::TOO_MANY_REQUESTS,
            "refused:xid-busy",
            Some(Duration::from_secs(1)),
        ),
        _ => {
            tracing::error!("native-history store error");
            empty(StatusCode::INTERNAL_SERVER_ERROR, None)
        }
    }
}

fn path_xid(text: &str) -> Option<[u8; 32]> {
    Xid::from_str(text).ok().map(|x| *x.as_bytes())
}

async fn body_bytes(headers: &HeaderMap, body: Body, cap: usize) -> Result<Vec<u8>, Response> {
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if declared.is_some_and(|n| n > cap) {
        return Err(empty(StatusCode::PAYLOAD_TOO_LARGE, None));
    }
    axum::body::to_bytes(body, cap)
        .await
        .map(|b| b.to_vec())
        .map_err(|_| empty(StatusCode::PAYLOAD_TOO_LARGE, None))
}

// ---------------------------------------------------------------------
// GET /native-history/v1 and GET /native-history/v1/{xid}
// ---------------------------------------------------------------------

async fn describe(State(svc): State<NativeHistory>, ConnectInfo(peer): ConnectInfo<SocketAddr>) -> Response {
    let _permit = match svc.admit(peer, Class::Read) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let mut map = vec![("service".into(), Value::Text(SERVICE.into()))];
    if let Some(base) = &svc.inner.config.base {
        map.push(("base".into(), Value::Text(base.clone())));
    }
    cbor(StatusCode::OK, Value::Map(map).to_bytes(), None)
}

async fn read_bundle(
    State(svc): State<NativeHistory>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(xid): Path<String>,
) -> Response {
    let _permit = match svc.admit(peer, Class::Read) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let not_found = || empty(StatusCode::NOT_FOUND, None);
    let Some(xid) = path_xid(&xid) else {
        return not_found();
    };
    if !svc.serves(&xid) {
        return not_found();
    }
    let history = match svc.inner.store.public_history(&xid).await {
        Ok(Some(h)) => h,
        Ok(None) => return not_found(),
        Err(err) => return fail(&err),
    };
    let (Some(last), Some(head)) = (history.chain.last(), history.head_digest) else {
        return not_found();
    };
    let document = match committed_document(&last.unsigned) {
        Some(digest) => match svc.inner.store.document(&xid, &digest).await {
            Ok(doc) => doc,
            Err(err) => return fail(&err),
        },
        None => None,
    };
    let signed = |r: &identikey_keys::native_authority::StoredRecord| Signed {
        record: r.unsigned.clone(),
        sigs: r.sigs.clone(),
    };
    let bundle = Bundle {
        xid,
        chain: history.chain.iter().map(signed).collect(),
        other: history
            .handoff
            .iter()
            .chain(history.evidence.iter())
            .map(signed)
            .collect(),
        head,
        document,
    };
    cbor(StatusCode::OK, bundle.to_bytes(), None)
}

// ---------------------------------------------------------------------
// POST /native-history/v1/{xid}/records
// ---------------------------------------------------------------------

async fn post_record(
    State(svc): State<NativeHistory>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(xid): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    // Stage 0.
    let permit = match svc.admit(peer, Class::Write) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let data = match body_bytes(&headers, body, svc.inner.limits.post_body).await {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let Some(xid) = path_xid(&xid) else {
        return empty(StatusCode::NOT_FOUND, None);
    };
    // Stage 1. Every answer here is a function of the request bytes.
    let Some((entry, document)) = read_post(&data) else {
        return empty(StatusCode::BAD_REQUEST, None);
    };
    if !entry.well_formed() {
        return plain(StatusCode::UNPROCESSABLE_ENTITY, "rejected:malformed", None);
    }
    let Some(read) = fields(&entry.record) else {
        return plain(StatusCode::UNPROCESSABLE_ENTITY, "rejected:malformed", None);
    };
    if read.xid != xid {
        return empty(StatusCode::BAD_REQUEST, None);
    }
    // Stage 2. One lookup in memory, the same for every XID.
    if !svc.serves(&xid) {
        svc.note("post", "refused:not-linked", None);
        return plain(StatusCode::CONFLICT, "refused:not-linked", None);
    }
    // From here the work runs to its end whether or not the client stays.
    let task = tokio::spawn(async move {
        let _permit = permit;
        svc.post_served(xid, entry, read.seq, read.prev, document).await
    });
    task.await
        .unwrap_or_else(|_| empty(StatusCode::INTERNAL_SERVER_ERROR, None))
}

impl NativeHistory {
    async fn post_served(
        &self,
        xid: [u8; 32],
        entry: Signed,
        seq: u64,
        prev: Option<[u8; 32]>,
        document: Option<Vec<u8>>,
    ) -> Response {
        let store = &self.inner.store;
        let limits = &self.inner.limits;
        let sound = self.inner.config.classical_sound;
        let digest = entry.digest();
        let not_linked = || {
            self.note("post", "refused:not-linked", Some((&xid, seq, Some(digest))));
            plain(StatusCode::CONFLICT, "refused:not-linked", None)
        };
        // Stage 3. Two reads, no lock, no replay.
        let head = match store.status(&xid).await {
            Ok(Some(h)) => h,
            Ok(None) => return not_linked(),
            Err(err) => return fail(&err),
        };
        let digests = match store.record_digests(&xid).await {
            Ok(d) => d,
            Err(err) => return fail(&err),
        };
        let mut verdict = if digests.iter().any(|d| d.digest == digest) {
            Some("duplicate".to_string())
        } else {
            None
        };
        if verdict.is_none() {
            if seq == 1 {
                // One record, verified here and not on a trial worker
                // (design section 5, stage 3). What bounds it is the
                // writes in flight and the source's rate.
                self.inner.verifier_attempts.add(1);
                let alone = entry.clone();
                let alone = tokio::task::spawn_blocking(move || {
                    NativeState::new().observe(&alone.record, &alone.sigs, sound)
                })
                .await
                .unwrap_or_else(|_| "rejected:malformed".into());
                if alone != "accepted" {
                    let outcome = verdict_outcome(&alone);
                    self.note("post", &outcome, Some((&xid, seq, Some(digest))));
                    return plain(status_of(&outcome), &outcome, None);
                }
            } else {
                let parent = digests
                    .iter()
                    .find(|d| d.kind == "chain" && d.seq == seq - 1)
                    .map(|d| d.digest);
                if seq > head.head_seq + 1 || parent.is_none() || parent != prev {
                    return not_linked();
                }
            }
        }
        // Stage 4. The trial, outside the head lock.
        let mut trial_state = None;
        let _guard;
        if verdict.is_none() {
            let Some(guard) = self.guard(xid) else {
                return plain(
                    StatusCode::TOO_MANY_REQUESTS,
                    "refused:xid-busy",
                    Some(Duration::from_secs(1)),
                );
            };
            _guard = guard;
            let heavy = self.heavy(&xid, &head);
            let Some(slot) = self.inner.trial.enter(heavy, limits.queue_wait).await else {
                return plain(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "refused:busy",
                    Some(Duration::from_secs(1)),
                );
            };
            let cached = lock(&self.inner.cache).get(&xid, &head);
            let state = match cached {
                Some(state) => state,
                None => {
                    let history = match store.public_history(&xid).await {
                        Ok(Some(h)) => h,
                        Ok(None) => return not_linked(),
                        Err(err) => return fail(&err),
                    };
                    let bytes = history_bytes(&history);
                    let for_build = head.clone();
                    let started = Instant::now();
                    let counter = Arc::clone(&self.inner.verifier_attempts);
                    let built =
                        tokio::task::spawn_blocking(move || build_state(&history, &for_build, &counter))
                            .await
                            .ok()
                            .flatten();
                    let Some(state) = built else {
                        return plain(
                            StatusCode::TOO_MANY_REQUESTS,
                            "refused:xid-busy",
                            Some(Duration::from_secs(1)),
                        );
                    };
                    let replay = started.elapsed();
                    lock(&self.inner.pace)
                        .entry(xid)
                        .and_modify(|p| p.replay = Some(replay))
                        .or_insert(Pace {
                            next: Instant::now(),
                            replay: Some(replay),
                            #[cfg(test)]
                            took: Duration::ZERO,
                            #[cfg(test)]
                            spacing: Duration::ZERO,
                        });
                    lock(&self.inner.cache).put(xid, state.clone(), head.clone(), bytes, limits);
                    state
                }
            };
            self.inner.verifier_attempts.add(1);
            let candidate = entry.clone();
            let observed = tokio::task::spawn_blocking(move || {
                let mut state = state;
                let verdict = state.observe(&candidate.record, &candidate.sigs, sound);
                (verdict, state)
            })
            .await;
            drop(slot);
            let Ok((observed, state)) = observed else {
                return empty(StatusCode::INTERNAL_SERVER_ERROR, None);
            };
            if !matches!(
                observed.as_str(),
                "duplicate" | "accepted" | "superseded" | "conflict" | "retained"
            ) {
                let outcome = verdict_outcome(&observed);
                self.note("post", &outcome, Some((&xid, seq, Some(digest))));
                return plain(status_of(&outcome), &outcome, None);
            }
            if observed != "duplicate" {
                trial_state = Some(state);
            }
            verdict = Some(observed);
        }
        let verdict = verdict.unwrap_or_default();
        // Stage 5. Only a candidate the trial classed as state-changing.
        let mut outcome = verdict.clone();
        let mut have = head.clone();
        if verdict != "duplicate" {
            if matches!(verdict.as_str(), "conflict" | "retained") {
                if head.evidence_count >= limits.evidence_held {
                    self.note("post", "refused:evidence-full", Some((&xid, seq, Some(digest))));
                    return plain(StatusCode::CONFLICT, "refused:evidence-full", None);
                }
                let own = lock(&self.inner.evidence)
                    .entry(xid)
                    .or_insert_with(|| Bucket::full(limits.evidence.1))
                    .take(limits.evidence);
                if let Err(wait) = own {
                    return plain(StatusCode::TOO_MANY_REQUESTS, "refused:rate", Some(wait));
                }
                if let Err(wait) = lock(&self.inner.evidence_host).take(limits.evidence_host) {
                    return plain(StatusCode::SERVICE_UNAVAILABLE, "refused:busy", Some(wait));
                }
            }
            let wait = lock(&self.inner.pace)
                .get(&xid)
                .map(|p| p.next.saturating_duration_since(Instant::now()))
                .filter(|w| !w.is_zero());
            if let Some(wait) = wait {
                return plain(StatusCode::TOO_MANY_REQUESTS, "refused:xid-busy", Some(wait));
            }
            // A heavy identity takes the pool's one heavy slot as well as
            // a worker, so heavy ingests run one at a time and a worker is
            // left for light identities.
            let heavy = self.heavy(&xid, &head);
            #[cfg(test)]
            let heavy = heavy && !self.inner.ignore_heavy_ingest.load(Ordering::SeqCst);
            let Some(slot) = self.inner.ingest.enter(heavy, limits.queue_wait).await else {
                return plain(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "refused:busy",
                    Some(Duration::from_secs(1)),
                );
            };
            let started = Instant::now();
            let ingested = self.ingest(&xid, &entry).await;
            let took = started.elapsed();
            drop(slot);
            let spacing = limits.spacing_after(took);
            lock(&self.inner.pace).insert(
                xid,
                Pace {
                    next: Instant::now() + spacing,
                    replay: Some(took),
                    #[cfg(test)]
                    took,
                    #[cfg(test)]
                    spacing,
                },
            );
            let ingested = match ingested {
                Ok(i) => i,
                Err(err) => return fail(&err),
            };
            outcome = wire_outcome(&ingested.outcome);
            match ingested.head {
                Some(now) => {
                    if let (Some(state), true) = (trial_state, ingested.outcome.wire() == verdict) {
                        let bytes = lock(&self.inner.cache)
                            .entries
                            .get(&xid)
                            .map_or(0, |e| e.bytes)
                            + (entry.record.len()
                                + entry.sigs.iter().map(|s| s.sig.len()).sum::<usize>())
                                * 2;
                        lock(&self.inner.cache).put(xid, state, now.clone(), bytes, limits);
                    }
                    have = now;
                }
                None => lock(&self.inner.cache).entries.remove(&xid).map_or((), |_| ()),
            }
            if status_of(&outcome) != StatusCode::OK {
                self.note("post", &outcome, Some((&xid, seq, Some(digest))));
                return plain(status_of(&outcome), &outcome, None);
            }
        }
        // The document, for a duplicate as well (design section 5).
        let document_word = match &document {
            None => None,
            Some(bytes) => {
                let now = match store.status(&xid).await {
                    Ok(Some(h)) => h,
                    Ok(None) => return not_linked(),
                    Err(err) => return fail(&err),
                };
                have = now.clone();
                let in_chain = digests
                    .iter()
                    .any(|d| d.kind == "chain" && d.digest == digest)
                    || outcome == "accepted";
                let commits = committed_document(&entry.record) == Some(sha256(bytes));
                let word = if in_chain && commits && seq < now.head_seq {
                    "document-head-moved"
                } else {
                    match self.keep_document(&xid, now.head_seq, bytes).await {
                        Ok(word) => word,
                        Err(err) => return fail(&err),
                    }
                };
                Some(word)
            }
        };
        self.note("post", &outcome, Some((&xid, seq, Some(digest))));
        cbor(
            StatusCode::OK,
            result_bytes(&outcome, Some(&have), document_word),
            None,
        )
    }
}

// ---------------------------------------------------------------------
// PUT /native-history/v1/{xid}, the seed
// ---------------------------------------------------------------------

/// The checks that need no signature work and nothing the host holds.
fn seed_shape(bundle: &Bundle, xid: &[u8; 32], base: Option<&str>) -> Result<(), &'static str> {
    let not_declared = "refused:not-declared";
    if bundle.xid != *xid || !bundle.other.is_empty() || bundle.chain.is_empty() {
        return Err(not_declared);
    }
    for (index, rec) in bundle.chain.iter().enumerate() {
        if !rec.well_formed() {
            return Err("rejected:malformed");
        }
        let Some(read) = fields(&rec.record) else {
            return Err("rejected:malformed");
        };
        if read.xid != *xid || read.seq != index as u64 + 1 {
            return Err(not_declared);
        }
    }
    let Some(last) = bundle.chain.last() else {
        return Err(not_declared);
    };
    if bundle.head != last.digest() {
        return Err(not_declared);
    }
    let Some(document) = &bundle.document else {
        return Err(not_declared);
    };
    if document.len() > MAX_DOCUMENT {
        return Err(not_declared);
    }
    let digest = sha256(document);
    if committed_document(&last.record) != Some(digest)
        || document_projection(xid, Some(&digest), document).is_err()
    {
        return Err(not_declared);
    }
    match base {
        Some(base) if document_names(document, base) => Ok(()),
        _ => Err(not_declared),
    }
}

async fn seed(
    State(svc): State<NativeHistory>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(xid): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let permit = match svc.admit(peer, Class::Seed) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let data = match body_bytes(&headers, body, svc.inner.limits.seed_body).await {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let Some(xid) = path_xid(&xid) else {
        return empty(StatusCode::NOT_FOUND, None);
    };
    let Some(bundle) = Bundle::from_bytes(&data) else {
        return empty(StatusCode::BAD_REQUEST, None);
    };
    drop(data);
    if bundle.chain.len() > svc.inner.limits.seed_records {
        return empty(StatusCode::PAYLOAD_TOO_LARGE, None);
    }
    if let Err(outcome) = seed_shape(&bundle, &xid, svc.inner.config.base.as_deref()) {
        svc.note("seed", outcome, None);
        return plain(status_of(outcome), outcome, None);
    }
    let task = tokio::spawn(async move {
        let _permit = permit;
        svc.seed_declared(xid, bundle).await
    });
    task.await
        .unwrap_or_else(|_| empty(StatusCode::INTERNAL_SERVER_ERROR, None))
}

/// Why a chain was not brought into the store.
enum Stop {
    Answer(String, Option<Duration>),
    Store(StoreError),
}

impl NativeHistory {
    async fn seed_declared(&self, xid: [u8; 32], bundle: Bundle) -> Response {
        let limits = &self.inner.limits;
        let busy = || plain(StatusCode::SERVICE_UNAVAILABLE, "refused:busy", Some(Duration::from_secs(1)));
        let Some(_slot) = self.inner.seed.enter(false, limits.queue_wait).await else {
            return busy();
        };
        // Verify from an empty state, outside any lock, before the store
        // is read or written for this XID.
        let sound = self.inner.config.classical_sound;
        let chain = bundle.chain.clone();
        let counter = Arc::clone(&self.inner.verifier_attempts);
        let checked = tokio::task::spawn_blocking(move || verify_chain(&chain, sound, &counter)).await;
        match checked {
            Ok(Checked::Ok(_)) => {}
            Ok(Checked::Refused(outcome)) => {
                self.note("seed", &outcome, None);
                return plain(status_of(&outcome), &outcome, None);
            }
            Err(_) => return empty(StatusCode::INTERNAL_SERVER_ERROR, None),
        }
        let last = bundle.chain.len() as u64;
        match self.bring(&xid, &bundle.chain, true).await {
            Ok(()) => {}
            Err(Stop::Store(err)) => return fail(&err),
            Err(Stop::Answer(outcome, wait)) => {
                let have = self.inner.store.status(&xid).await.ok().flatten();
                self.note("seed", &outcome, Some((&xid, last, None)));
                let stored = status_of(&outcome) == StatusCode::OK;
                return cbor(
                    status_of(&outcome),
                    result_bytes(&outcome, have.as_ref().filter(|_| stored), None),
                    wait,
                );
            }
        }
        let document = bundle.document.as_deref().unwrap_or_default();
        let word = match self.keep_document(&xid, last, document).await {
            Ok(word) => word,
            Err(err) => return fail(&err),
        };
        let have = match self.inner.store.status(&xid).await {
            Ok(h) => h,
            Err(err) => return fail(&err),
        };
        let outcome = if matches!(word, "stored" | "held") {
            "seeded"
        } else {
            "refused:not-declared"
        };
        self.note("seed", outcome, Some((&xid, last, Some(bundle.head))));
        cbor(
            status_of(outcome),
            result_bytes(outcome, have.as_ref().filter(|_| outcome == "seeded"), Some(word)),
            None,
        )
    }

    /// Brings a verified chain into the store, record by record. With
    /// `evidence` false (issuer-sync) it stores nothing unless what the
    /// store holds is an active prefix of the chain, so no record can
    /// become evidence. With `evidence` true (a seed) the verifier
    /// decides, under the evidence limits.
    async fn bring(&self, xid: &[u8; 32], chain: &[Signed], evidence: bool) -> Result<(), Stop> {
        let limits = &self.inner.limits;
        let store = &self.inner.store;
        let quiet = |word: &str| Stop::Answer(word.to_string(), None);
        let Some(_guard) = self.guard(*xid) else {
            return Err(Stop::Answer(
                "refused:xid-busy".into(),
                Some(Duration::from_secs(1)),
            ));
        };
        let head = store.status(xid).await.map_err(Stop::Store)?;
        let digests: Vec<RecordDigest> = store.record_digests(xid).await.map_err(Stop::Store)?;
        if let Some(head) = &head {
            if !evidence {
                let prefix = head.status == "active"
                    && head.handoff_digest.is_none()
                    && head.evidence_count == 0
                    && head.head_seq <= chain.len() as u64
                    // No pin that the sent chain does not satisfy.
                    && head.pin.is_none_or(|(seq, digest)| {
                        usize::try_from(seq)
                            .ok()
                            .and_then(|s| chain.get(s.checked_sub(1)?))
                            .is_some_and(|sent| sent.digest() == digest)
                    })
                    && digests.iter().all(|d| {
                        d.kind == "chain"
                            && usize::try_from(d.seq)
                                .ok()
                                .and_then(|s| chain.get(s.checked_sub(1)?))
                                .is_some_and(|sent| sent.digest() == d.digest)
                    });
                if !prefix {
                    return Err(quiet("not-synced"));
                }
            }
        } else {
            let count = store.native_count().await.map_err(Stop::Store)?;
            if count >= limits.native_xids {
                return Err(Stop::Answer(
                    "refused:host-full".into(),
                    Some(Duration::from_secs(3_600)),
                ));
            }
            if let Err(wait) = lock(&self.inner.new_xids).take(limits.new_xids) {
                return Err(Stop::Answer("refused:rate".into(), Some(wait)));
            }
        }
        // What the request would write. Nothing is written before every
        // limit that applies to it has been charged.
        let stored_seq = head.as_ref().map_or(0, |h| h.head_seq);
        let handoff = head.as_ref().is_some_and(|h| h.handoff_digest.is_some());
        let mut missing: Vec<&Signed> = Vec::new();
        for (index, rec) in chain.iter().enumerate() {
            let seq = index as u64 + 1;
            let digest = rec.digest();
            let held = digests.iter().find(|d| d.kind == "chain" && d.seq == seq);
            if held.is_some_and(|d| d.digest == digest) {
                continue;
            }
            if !evidence {
                // Issuer-sync: the prefix check above left only records
                // past the stored head.
                missing.push(rec);
                continue;
            }
            if digests.iter().any(|d| d.digest == digest) {
                // Held, and not as chain: the verifier's word for it. The
                // record is not in the host's chain, so this is no seed.
                return Err(quiet("duplicate"));
            }
            // The verifier makes a record evidence when its sequence is
            // occupied: by a chain record, or, one past the head, by a
            // handoff (a host with chain 1..n and a handoff at n + 1 has no
            // chain record there). Such a record is charged as evidence
            // before it reaches the store, as a POST of it would be.
            let occupied = held.is_some() || (handoff && seq == stored_seq + 1);
            if occupied {
                let evidence_held = head.as_ref().map_or(0, |h| h.evidence_count);
                if evidence_held >= limits.evidence_held {
                    return Err(quiet("refused:evidence-full"));
                }
                let own = lock(&self.inner.evidence)
                    .entry(*xid)
                    .or_insert_with(|| Bucket::full(limits.evidence.1))
                    .take(limits.evidence);
                if let Err(wait) = own {
                    return Err(Stop::Answer("refused:rate".into(), Some(wait)));
                }
                if let Err(wait) = lock(&self.inner.evidence_host).take(limits.evidence_host) {
                    return Err(Stop::Answer("refused:busy".into(), Some(wait)));
                }
                // The verifier stops a seed at its first record that is
                // not accepted, so nothing after this one is sent.
                missing.push(rec);
                break;
            }
            missing.push(rec);
        }
        if missing.is_empty() {
            return Ok(());
        }
        // The spacing of section 5 holds between requests, for a seed as
        // for a POST. It is not applied between the records of one seed.
        if head.is_some() {
            let wait = lock(&self.inner.pace)
                .get(xid)
                .map(|p| p.next.saturating_duration_since(Instant::now()))
                .filter(|w| !w.is_zero());
            if let Some(wait) = wait {
                return Err(Stop::Answer("refused:xid-busy".into(), Some(wait)));
            }
        }
        let busy = |err: StoreError| match err {
            StoreError::Busy => Stop::Answer(
                "refused:xid-busy".into(),
                Some(Duration::from_secs(1)),
            ),
            other => Stop::Store(other),
        };
        let started = Instant::now();
        let result = if evidence {
            let mut result = Ok(());
            for rec in missing {
                let ingested = self.ingest(xid, rec).await.map_err(busy);
                match ingested.map(|i| i.outcome) {
                    Ok(Outcome::Accepted | Outcome::Duplicate) => {}
                    Ok(other) => {
                        result = Err(quiet(&wire_outcome(&other)));
                        break;
                    }
                    Err(stop) => {
                        result = Err(stop);
                        break;
                    }
                }
            }
            result
        } else {
            // Issuer-sync: all of the missing records or none (review B5).
            // A provider left at a head in the middle of the chain could
            // still authorize a key the person has since removed.
            self.inner.ingests.add(1);
            self.slow_store(xid).await;
            let run: Vec<(&[u8], &[RawSig])> = missing
                .iter()
                .map(|r| (r.record.as_slice(), r.sigs.as_slice()))
                .collect();
            match store
                .ingest_chain_run(xid, &run, self.inner.config.classical_sound)
                .await
            {
                Ok(done) if matches!(done.outcome, Outcome::Accepted) => Ok(()),
                Ok(_) => Err(quiet("not-synced")),
                Err(err) => Err(busy(err)),
            }
        };
        let took = started.elapsed();
        lock(&self.inner.cache).entries.remove(xid);
        let spacing = limits.spacing_after(took);
        {
            let mut pace = lock(&self.inner.pace);
            let replay = pace.get(xid).and_then(|p| p.replay);
            pace.insert(
                *xid,
                Pace {
                    next: Instant::now() + spacing,
                    replay,
                    #[cfg(test)]
                    took,
                    #[cfg(test)]
                    spacing,
                },
            );
        }
        result
    }
}

// ---------------------------------------------------------------------
// POST /native-history/v1/issuer-sync (design 4.6)
// ---------------------------------------------------------------------

async fn issuer_sync(
    State(svc): State<NativeHistory>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    method: Method,
    headers: HeaderMap,
    body: Body,
) -> Response {
    // Without the approval routes there is no such route.
    let Some(proof) = svc.inner.proof.clone() else {
        return empty(StatusCode::NOT_FOUND, None);
    };
    if method != Method::POST {
        return empty(StatusCode::NOT_FOUND, None);
    }
    // Step 1.
    let permit = match svc.admit(peer, Class::Seed) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let data = match body_bytes(&headers, body, svc.inner.limits.seed_body).await {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let secret = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .and_then(|v| URL_SAFE_NO_PAD.decode(v).ok());
    // Everything above was decided from the request alone and has a
    // transport answer (413, 429, 503). From here, where the ticket is
    // looked at, there are two answers and no other: `synced`, and
    // `not-synced` with one status, one body and no header that varies.
    let request = read_sync(&data);
    drop(data);
    let task = tokio::spawn(async move {
        let _permit = permit;
        let synced = match (request, secret) {
            (Some(request), Some(secret)) => svc.sync(proof, request, secret).await,
            _ => false,
        };
        if synced {
            svc.note("issuer-sync", "synced", None);
            plain(StatusCode::OK, "synced", None)
        } else {
            svc.note("issuer-sync", "not-synced", None);
            plain(StatusCode::CONFLICT, "not-synced", None)
        }
    });
    task.await
        .unwrap_or_else(|_| plain(StatusCode::CONFLICT, "not-synced", None))
}

impl NativeHistory {
    /// `false` is `not-synced`, for every reason alike: a refusal of the
    /// ticket, of the chain, of what the store holds, a host with no
    /// worker free, a store error. Nothing here has another answer.
    async fn sync(&self, proof: TicketProof, request: SyncRequest, secret: Vec<u8>) -> bool {
        let now = self.now();
        // Steps 2 to 4, in the approval module.
        self.inner.proof_calls.add(1);
        let Some(proved) = proof(ProofRequest {
            tkt: request.tkt,
            app_secret: secret,
            transcript: request.transcript.clone(),
            sig: request.sig,
            now,
        })
        .await
        else {
            return false;
        };
        // One request may pass step 4 for each ticket.
        let exp = ApprovalTranscript::from_bytes(&request.transcript)
            .map(|t| t.expires_at)
            .unwrap_or(now);
        {
            let mut used = lock(&self.inner.synced);
            used.retain(|_, until| *until >= now);
            if used.insert(request.tkt, exp.max(now)).is_some() {
                return false;
            }
        }
        // Step 5. Shape, no signature work. The record cap is checked
        // here, after the ticket's one sync was spent at step 4.
        let chain = request.chain;
        if chain.len() > self.sync_record_cap() {
            return false;
        }
        let Some(last) = chain.last() else {
            return false;
        };
        for (index, rec) in chain.iter().enumerate() {
            let shaped = rec.well_formed()
                && fields(&rec.record)
                    .is_some_and(|f| f.xid == proved.xid && f.seq == index as u64 + 1);
            if !shaped {
                return false;
            }
        }
        if last.digest() != proved.ast {
            return false;
        }
        let listed = fields(&last.record)
            .is_some_and(|f| lists_auth_key(&f.value, &proved.key_alg, &proved.key, now));
        if !listed {
            return false;
        }
        // Step 6. Verify from an empty state on the seed worker.
        // No worker in time is `not-synced` too: the ticket is spent, and a
        // 503 here would be a third answer given only to a proved caller.
        let Some(_slot) = self.inner.seed.enter(false, self.inner.limits.queue_wait).await else {
            return false;
        };
        let sound = self.inner.config.classical_sound;
        let ast = hex(&proved.ast);
        let to_check = chain.clone();
        let counter = Arc::clone(&self.inner.verifier_attempts);
        let verified = tokio::task::spawn_blocking(move || match verify_chain(&to_check, sound, &counter) {
            Checked::Ok(state) => {
                let summary = state.summary(sound);
                summary.status == "active" && summary.authority.as_deref() == Some(ast.as_str())
            }
            Checked::Refused(_) => false,
        })
        .await
        .unwrap_or(false);
        if !verified {
            return false;
        }
        // Steps 7 and 8. The first read of anything held for the XID.
        // Every refusal from here is `not-synced`: a refusal that named
        // the new-XID allowance would say the provider held nothing.
        match self.bring(&proved.xid, &chain, false).await {
            Ok(()) => true,
            Err(Stop::Answer(_, _)) => false,
            // A store error as well: 500 would be a third answer, given
            // only after the proof and only on some states of the store.
            Err(Stop::Store(_)) => {
                tracing::error!("native-history store error in issuer-sync");
                false
            }
        }
    }

    fn sync_record_cap(&self) -> usize {
        #[cfg(test)]
        {
            let forced = self.inner.sync_records.load(Ordering::Relaxed);
            if forced != 0 {
                return forced as usize;
            }
        }
        self.inner.limits.seed_records
    }
}

// ---------------------------------------------------------------------
// Mounting
// ---------------------------------------------------------------------

pub fn with_native_history(app: Router, history: Option<NativeHistory>) -> Router {
    let Some(history) = history else {
        let off = || async { StatusCode::NOT_FOUND };
        return app.merge(
            Router::new()
                .route(BASE, any(off))
                .route(&format!("{BASE}/"), any(off))
                .route(&format!("{BASE}/{{*rest}}"), any(off)),
        );
    };
    app.merge(history.router())
}

/// The alone mode's whole router: the service and nothing else.
pub fn alone_router(history: NativeHistory) -> Router {
    history
        .router()
        .fallback(|| async { StatusCode::NOT_FOUND })
}

/// `identikey-server native-history serve --bind <addr> [--tls-cert <pem> --tls-key <pem>]`.
/// It reads `DATABASE_URL`, the base, and the classical-soundness value.
/// It reads no wrap key, signing key, salt, WebAuthn setting, or client.
pub async fn command(args: &[String]) -> Result<(), BoxError> {
    let usage = "usage: identikey-server native-history serve --bind <addr> [--tls-cert <pem> --tls-key <pem>]";
    if args.first().map(String::as_str) != Some("serve") {
        return Err(usage.into());
    }
    let mut bind = None;
    let mut cert = None;
    let mut key = None;
    let mut rest = args.iter().skip(1);
    while let Some(flag) = rest.next() {
        let value = rest.next().ok_or(usage)?;
        match flag.as_str() {
            "--bind" => bind = Some(value.parse::<SocketAddr>()?),
            "--tls-cert" => cert = Some(value.clone()),
            "--tls-key" => key = Some(value.clone()),
            _ => return Err(usage.into()),
        }
    }
    let bind = bind.ok_or(usage)?;
    if cert.is_some() != key.is_some() {
        return Err("--tls-cert and --tls-key go together".into());
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let config = Config::from_env()?;
    let url = std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL is required")?;
    let store = identikey_keys::KeysStore::connect(&url).await?;
    store.migrate().await?;
    let history = NativeHistory::boot(store.pool().clone(), config.clone(), Limits::from_env()?, None).await?;
    let app = alone_router(history);
    let listener = tokio::net::TcpListener::bind(bind).await?;
    let addr = listener.local_addr()?;
    match &config.base {
        Some(base) => tracing::info!(%addr, base = %base, "native history host listening"),
        None => tracing::warn!(%addr, "native history host listening with no base: it serves no identity"),
    }
    match (cert, key) {
        (Some(cert), Some(key)) => serve_tls(listener, app, &cert, &key).await,
        _ => {
            tracing::warn!("no TLS: put this behind your own terminator; per-source limits then apply to the terminator");
            axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
                .with_graceful_shutdown(async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await?;
            Ok(())
        }
    }
}

async fn serve_tls(listener: tokio::net::TcpListener, app: Router, cert: &str, key: &str) -> Result<(), BoxError> {
    use hyper_util::rt::TokioIo;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let _ = rustls::crypto::ring::default_provider().install_default();
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(cert)?.collect::<Result<_, _>>()?;
    let key = PrivateKeyDer::from_pem_file(key)?;
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    loop {
        let (tcp, peer) = tokio::select! {
            accepted = listener.accept() => accepted?,
            _ = tokio::signal::ctrl_c() => return Ok(()),
        };
        let acceptor = acceptor.clone();
        // The peer of the TLS socket is the source, as with plain HTTP.
        let app = app.clone().layer(axum::Extension(ConnectInfo(peer)));
        tokio::spawn(async move {
            let Ok(tls) = acceptor.accept(tcp).await else {
                return;
            };
            let service = hyper_util::service::TowerToHyperService::new(app);
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(tls), service)
                .await;
        });
    }
}

#[cfg(test)]
impl NativeHistory {
    pub(crate) fn lines(&self) -> Vec<String> {
        lock(&self.inner.lines).clone()
    }

    pub(crate) fn ingest_calls(&self) -> u64 {
        self.inner.ingests.get()
    }

    #[allow(dead_code)]
    pub(crate) fn set_now(&self, now: u64) {
        self.inner.now_override.store(now, Ordering::Relaxed);
    }

    pub(crate) fn hold(&self, xid: [u8; 32]) -> Option<impl Drop> {
        self.guard(xid)
    }

    /// Proof calls and record-verifier attempts, as `Inner` defines
    /// them. They count calls this module made. They are not a count of
    /// signature checks: a proof call can fail before any signature, a
    /// replay is counted whole before it runs, and the store's own
    /// replay is not in them.
    pub(crate) fn work(&self) -> (u64, u64) {
        (self.inner.proof_calls.get(), self.inner.verifier_attempts.get())
    }

    /// Puts a barrier in the store call of these identities, or with
    /// `None` takes it away. Returns the two ends: `arrived` gains a
    /// permit for each call that reached the barrier, and each permit
    /// added to `release` lets one through.
    pub(crate) fn gate_store(&self, xids: Option<Vec<[u8; 32]>>) -> (Arc<Semaphore>, Arc<Semaphore>) {
        let arrived = Arc::new(Semaphore::new(0));
        let release = Arc::new(Semaphore::new(0));
        *lock(&self.inner.store_gate) = xids.map(|xids| StoreGate {
            xids,
            arrived: Arc::clone(&arrived),
            release: Arc::clone(&release),
        });
        (arrived, release)
    }

    pub(crate) fn ignore_heavy_ingest(&self, on: bool) {
        self.inner.ignore_heavy_ingest.store(on, Ordering::SeqCst);
    }

    /// The store pool as it is now: workers free, whether the one heavy
    /// slot is free, and how many requests wait (light, heavy).
    pub(crate) fn ingest_pool(&self) -> (usize, bool, usize, usize) {
        let pool = &self.inner.ingest;
        (
            pool.workers.available_permits(),
            pool.heavy.available_permits() == 1,
            pool.waiting[0].load(Ordering::SeqCst),
            pool.waiting[1].load(Ordering::SeqCst),
        )
    }

    pub(crate) fn slow_store_by(&self, delay: Duration) {
        *lock(&self.inner.ingest_delay) = delay;
    }

    /// 0 lifts it: the host's own cap applies again.
    pub(crate) fn cap_sync_records(&self, cap: u64) {
        self.inner.sync_records.store(cap, Ordering::Relaxed);
    }

    /// How long the last store call for the XID took, the wait set after
    /// it, and how much of that wait is left.
    pub(crate) fn pace_of(&self, xid: &[u8; 32]) -> Option<(Duration, Duration, Duration)> {
        lock(&self.inner.pace)
            .get(xid)
            .map(|p| (p.took, p.spacing, p.next.saturating_duration_since(Instant::now())))
    }

    /// Takes every free worker of a pool (`trial`, `ingest`, `seed`) or
    /// every free in-flight slot (`writes`), as running work would.
    pub(crate) fn occupy(&self, what: &str) -> Vec<OwnedSemaphorePermit> {
        let semaphore = match what {
            "trial" => &self.inner.trial.workers,
            "ingest" => &self.inner.ingest.workers,
            "seed" => &self.inner.seed.workers,
            _ => &self.inner.writes,
        };
        let mut held = Vec::new();
        while let Ok(permit) = Arc::clone(semaphore).try_acquire_owned() {
            held.push(permit);
        }
        held
    }

    /// Takes the trial pool's one heavy slot, as a long heavy trial does.
    pub(crate) async fn take_heavy_trial(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.inner.trial.heavy).acquire_owned().await.ok()
    }
}

#[cfg(test)]
mod pool_tests {
    //! Recheck C5: the queues themselves, with work that stays in a
    //! worker, entrants that wait, a queue that is full, and waits that
    //! run out.
    use super::*;

    const SHORT: Duration = Duration::from_millis(300);

    #[tokio::test]
    async fn a_full_queue_refuses_at_once_and_a_wait_runs_out() {
        let pool = Arc::new(Pool::new(1, 2));
        let running = pool.enter(false, SHORT).await.expect("the one worker");
        // Two entrants wait behind it. That is the whole queue.
        let waiters: Vec<_> = (0..2)
            .map(|_| {
                let pool = Arc::clone(&pool);
                tokio::spawn(async move {
                    let started = Instant::now();
                    (pool.enter(false, SHORT).await.is_some(), started.elapsed())
                })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(60)).await;
        // A third is refused without waiting.
        let started = Instant::now();
        assert!(pool.enter(false, SHORT).await.is_none());
        assert!(started.elapsed() < Duration::from_millis(100), "{:?}", started.elapsed());
        // The two that waited give up when their wait is over, not before.
        for waiter in waiters {
            let (entered, waited) = waiter.await.unwrap();
            assert!(!entered);
            assert!(waited >= SHORT - Duration::from_millis(10), "{waited:?}");
        }
        // Their places in the queue are free again: the next entrant
        // waits its own time out and is not refused at once.
        let started = Instant::now();
        assert!(pool.enter(false, Duration::from_millis(120)).await.is_none());
        assert!(started.elapsed() >= Duration::from_millis(110), "{:?}", started.elapsed());
        // And one that is still waiting when the worker is freed gets it.
        let next = {
            let pool = Arc::clone(&pool);
            tokio::spawn(async move { pool.enter(false, Duration::from_secs(5)).await.is_some() })
        };
        tokio::time::sleep(Duration::from_millis(60)).await;
        drop(running);
        assert!(next.await.unwrap());
    }

    #[tokio::test]
    async fn heavy_work_holds_one_worker_and_light_work_passes_it() {
        let pool = Arc::new(Pool::new(2, 1));
        let heavy = pool.enter(true, SHORT).await.expect("the heavy slot and a worker");
        // A second heavy job waits for the heavy slot and holds no worker.
        let second = {
            let pool = Arc::clone(&pool);
            tokio::spawn(async move { pool.enter(true, Duration::from_secs(5)).await.is_some() })
        };
        tokio::time::sleep(Duration::from_millis(60)).await;
        // The heavy queue is full. A third heavy job is refused at once.
        let started = Instant::now();
        assert!(pool.enter(true, SHORT).await.is_none());
        assert!(started.elapsed() < Duration::from_millis(100));
        // Light work is not behind any of that: the second worker is its.
        let started = Instant::now();
        let light = pool.enter(false, SHORT).await.expect("light work beside two heavy jobs");
        assert!(started.elapsed() < Duration::from_millis(100));
        // Both workers are taken now. More light work waits and gives up.
        let started = Instant::now();
        assert!(pool.enter(false, SHORT).await.is_none());
        assert!(started.elapsed() >= SHORT - Duration::from_millis(10));
        // The waiting heavy job runs when the first heavy job ends, even
        // though the light job still has its worker.
        drop(heavy);
        assert!(second.await.unwrap());
        drop(light);
    }
}
