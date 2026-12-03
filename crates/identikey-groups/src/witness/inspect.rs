//! Receipt inspection (profile 6.4 rule 11): what a witness reads out of an
//! `op` to test a receipt against its own key.
//!
//! This is not a check of an entry. It finds the entry bytes a receipt
//! would have been signed over, and the sequences it could have been signed
//! at, in an `op` that may fail step 1 of group standard §14.

use dcbor::{CBOR, CBORCase};
use identikey_group::{Entry, entry, why_unreadable};

use crate::wire;

const TAG_ENVELOPE: u64 = 200;
const TAG_LEAF: u64 = 201;

/// What inspection reads from an `op` whose entry bytes can be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Readable {
    pub entry_hash: [u8; 32],
    /// The sequences the `op` names by itself: 0 for a founding entry, and
    /// the body's `seq` for an entry the verifier reads.
    pub named: Vec<u64>,
    /// The one parent, when `parent-hashes` holds exactly one 32-byte hash.
    /// The sequence after it is a candidate when it is a row.
    pub parent: Option<[u8; 32]>,
}

fn tagged(cbor: &CBOR, want: u64) -> Option<&CBOR> {
    match cbor.as_case() {
        CBORCase::Tagged(tag, inner) if tag.value() == want => Some(inner),
        _ => None,
    }
}

fn field<'a>(map: &'a CBOR, name: &str) -> Option<&'a CBOR> {
    map.as_map()?
        .iter()
        .find(|(k, _)| k.as_text() == Some(name))
        .map(|(_, v)| v)
}

/// Whether the verifier reads an entry of this kind with this body
/// (group standard §15). The answer is the verifier's own classifier,
/// which looks at an entry's `kind` and `body` and nothing else. The value
/// built here holds those two and nothing real in its other fields; it is
/// never a decoded entry and is never checked, replayed, or stored. `true`
/// means "not unreadable", not "valid".
fn verifier_reads(kind: &str, body: &[u8]) -> bool {
    let classification_only = Entry {
        kind: kind.to_owned(),
        body: body.to_vec(),
        actor: [0u8; 32],
        parent: None,
        hlc: (0, 0),
        signatures: Vec::new(),
        core_map: Vec::new(),
        entry_bytes: Vec::new(),
        entry_hash: [0u8; 32],
        sign_digest: [0u8; 32],
    };
    why_unreadable(&classification_only).is_none()
}

/// Read the entry bytes out of an `op`, if it has any: `op` is one item of
/// deterministic CBOR that is tag 200 around an array whose first element
/// is tag 200 around tag 201 around a map. The entry bytes are `D8 C8 D8
/// C9` followed by that map (group standard §4.2). Every `op` that passes
/// `Entry::decode` gives the same bytes here.
pub(super) fn read(op: &[u8]) -> Option<Readable> {
    let outer = wire::decode(op, wire::MAX_BODY_DEPTH)?;
    let items = tagged(&outer, TAG_ENVELOPE)?.as_array()?;
    let core = tagged(tagged(items.first()?, TAG_ENVELOPE)?, TAG_LEAF)?;
    core.as_map()?;
    let entry_bytes = entry::entry_bytes(&core.to_cbor_data());

    let kind = field(core, "kind").and_then(CBOR::as_text);
    let body = field(core, "body").and_then(|b| b.as_byte_string());
    let parents = field(core, "parent-hashes").and_then(|p| p.as_array());

    let mut named = Vec::new();
    // 0, for a founding entry: the founding kind with no parent. This does
    // not depend on its body.
    if kind == Some(entry::KIND_FOUND) && parents.is_some_and(<[CBOR]>::is_empty) {
        named.push(0);
    }
    // The body's `seq`, where step 2 of §14 gives that field its meaning:
    // an entry the verifier reads, whose body is canonical dCBOR and a map.
    if let (Some(kind), Some(body)) = (kind, body)
        && verifier_reads(kind, body)
        && let Some(seq) = wire::decode(body, wire::MAX_BODY_DEPTH)
            .as_ref()
            .and_then(|b| field(b, "seq"))
            .and_then(wire::as_unsigned)
        && !named.contains(&seq)
    {
        named.push(seq);
    }
    let parent = match parents {
        Some([one]) => one.as_byte_string().and_then(|b| b.try_into().ok()),
        _ => None,
    };
    Some(Readable {
        entry_hash: entry::entry_hash(&entry_bytes),
        named,
        parent,
    })
}

/// The key a founding entry names as its witness, read from its body at
/// `policy`, then `witness`, then `key` (group standard, `Policy`), without
/// checking the rest of the body. `None` when any of the three is missing
/// or the value is not a `Key`.
pub(super) fn founding_witness(body: &[u8]) -> Option<identikey_group::Key> {
    let body = wire::decode(body, wire::MAX_BODY_DEPTH)?;
    let key = field(field(field(&body, "policy")?, "witness")?, "key")?;
    identikey_group::Key::from_cbor(key).ok()
}
