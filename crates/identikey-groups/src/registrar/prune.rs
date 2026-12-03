//! Pruning founding proposals: the operator's maintenance, and the only way
//! an unsettled founding proposal is dropped.
//!
//! No request deletes a founding proposal that has not settled, and no
//! request reads a clock to judge one's age. A founding proposal that
//! exists is held, read, merged into, and counted, whatever its age. This
//! operation is run by the operator (`identikey-server group-registrar
//! prune-founding`); it is not an HTTP route and no traffic triggers it.
//!
//! The 30 days are garbage collection, not abuse protection: a party filling
//! the pool on purpose refills it at once. The answer to that is the
//! operator's limits.

use sqlx::PgPool;

use super::{Clock, FOUNDING_RETENTION_SECS, saturate, store};

/// What the prune did with one candidate group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PruneOutcome {
    /// The founding proposal was unsettled and at least 30 days old by the
    /// clock read under the group's turn. Its row is deleted.
    Deleted,
    /// Another request held the group's turn. The prune did not wait.
    Busy,
    /// A settled founding entry is held for the XID. Nothing of it is
    /// touched; a proposal row left beside it is removed.
    Settled,
    /// The founding proposal was gone when the row was re-read.
    Gone,
    /// By the clock read under the group's turn, the proposal was stored
    /// less than 30 days ago.
    TooNew,
}

impl PruneOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            PruneOutcome::Deleted => "deleted",
            PruneOutcome::Busy => "busy",
            PruneOutcome::Settled => "settled",
            PruneOutcome::Gone => "gone",
            PruneOutcome::TooNew => "too-new",
        }
    }
}

/// One line of the prune's report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pruned {
    pub xid: [u8; 32],
    pub outcome: PruneOutcome,
}

/// Prune founding proposals that have not settled and were first stored at
/// least 30 days ago.
///
/// A scan with no lock lists candidates, and the list decides nothing. Each
/// candidate group is then handled in one transaction of its own: take the
/// group's turn by a try that does not wait, and skip the group if it is
/// busy; read the clock, under the turn; re-read the row; delete it if it is
/// still an unsettled founding proposal first stored at least 30 days before
/// that reading; commit.
///
/// It holds one group's turn at a time and never the founding pool's turn,
/// so it cannot be part of a wait cycle. A clock that goes backwards, or
/// reads differently in another process, can only delay a deletion.
pub async fn prune_founding(pool: &PgPool, clock: &Clock) -> sqlx::Result<Vec<Pruned>> {
    let scanned_at = clock();
    let Some(cutoff) = scanned_at.checked_sub(FOUNDING_RETENTION_SECS) else {
        return Ok(Vec::new());
    };
    let candidates = {
        let mut conn = pool.acquire().await?;
        store::founding_candidates(&mut conn, saturate(cutoff)).await?
    };

    let mut report = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        let Ok(xid) = <[u8; 32]>::try_from(candidate.as_slice()) else {
            continue;
        };
        let mut tx = pool.begin().await?;
        let outcome = if !store::try_lock_group(&mut tx, &xid).await? {
            PruneOutcome::Busy
        } else {
            // Only this reading, made under the turn, decides a deletion.
            let now = clock();
            match store::founding_stored_at(&mut tx, &xid).await? {
                None => PruneOutcome::Gone,
                Some(_) if store::tip(&mut tx, &xid).await?.is_some() => {
                    store::delete_founding(&mut tx, &xid).await?;
                    PruneOutcome::Settled
                }
                Some(stored_at)
                    if stored_at.saturating_add(saturate(FOUNDING_RETENTION_SECS))
                        > saturate(now) =>
                {
                    PruneOutcome::TooNew
                }
                Some(_) => {
                    store::delete_founding(&mut tx, &xid).await?;
                    PruneOutcome::Deleted
                }
            }
        };
        tx.commit().await?;
        report.push(Pruned { xid, outcome });
    }
    Ok(report)
}
