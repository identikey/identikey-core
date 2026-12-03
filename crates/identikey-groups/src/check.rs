//! What both roles make of the verifier's check (profile section 3).
//!
//! Nothing here checks an entry. These functions call the `identikey-group`
//! verifier and name its result the way the profile does: approved, open,
//! refused, and for an unreadable entry whether §15 check 4 holds.

use identikey_group::{
    Applied, Checked, Key, Presented, Reason, Rejected, UnreadableEntry, check_entry,
    check_founding, replay,
    settle::{self, By, Receipt},
};

use crate::wire::{ErrorName, Refusal};

/// `entry-rejected` with the verifier's reason and sequence.
pub(crate) fn rejected(r: Rejected) -> Refusal {
    Refusal::new(ErrorName::EntryRejected)
        .reason(r.reason.name())
        .seq(r.seq)
}

/// The four reasons that mean an entry fails only for want of signatures
/// (profile section 3): it is open.
pub(crate) fn wants_signatures(reason: Reason) -> bool {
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
pub(crate) fn check(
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

/// Read the supplied keys, now that the check is reached. An element that
/// is not a `Key` is a fault of the entry (group standard §13). As the
/// verifier does for a bundle, a fault the entry has before its signatures
/// are looked at answers first: the entry is checked with no keys, and its
/// own reason is the answer unless that is only the key count.
pub(crate) fn read_keys(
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

/// §15 check 4: a receipt by the witness of the state before the entry,
/// over its sequence and entry hash.
pub(crate) fn established(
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

/// Replay a stored chain from its founding entry: each item is a signed
/// entry with its keys, and `hashes` are the entry hashes the store holds
/// for them, in order. `None` when the chain does not replay whole: an
/// entry fails, one is unreadable, or a hash differs.
pub(crate) fn replay_whole(
    xid: &[u8; 32],
    chain: &[(Vec<u8>, Vec<Key>)],
    hashes: &[&[u8]],
) -> Option<Vec<Applied>> {
    let presented: Vec<Presented<'_>> = chain
        .iter()
        .map(|(op, keys)| Presented { signed: op, keys })
        .collect();
    let replayed = replay(xid, &presented).ok()?;
    let whole = replayed.unreadable.is_none()
        && replayed.steps.len() == hashes.len()
        && replayed
            .steps
            .iter()
            .zip(hashes)
            .all(|(step, hash)| step.entry_hash().as_slice() == *hash);
    whole.then_some(replayed.steps)
}
