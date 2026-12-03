//! What the operator does to a witness from the command line: admit a
//! group (profile 6.3), start and end recovery (profile 6.10), and read
//! its state. None of this is an HTTP route.

use identikey_group::{
    Entry, Key, Reason, Stored,
    settle::By,
    stored::StoredTip,
    verify::{Input, Verdict, verify},
};

use super::{DbSettings, Witness, store};
use crate::{check::replay_whole, wire::RawBundle};

/// A command could not run.
#[derive(Debug, thiserror::Error)]
pub enum AdminError {
    #[error("the group witness refuses this database: {0}")]
    Unsafe(&'static str),
    #[error("group witness: database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error(
        "ending recovery needs both statements: that the register holds every receipt \
         this key has signed (--register-complete) and that no other process signs with \
         this key (--sole-signer). Nothing was changed."
    )]
    StatementsMissing,
}

/// Why a well-formed bundle was not admitted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdmitRefusal {
    /// The witness already serves the group. Its chain grows by the routes.
    Served,
    /// The verifier did not accept the bundle from the given tip. The text
    /// is the verdict, with the reason of a rejection.
    NotAccepted(String),
    /// The bundle's chain does not end at the given tip.
    EndsElsewhere,
}

impl std::fmt::Display for AdmitRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AdmitRefusal::Served => f.write_str("the witness already serves this group"),
            AdmitRefusal::NotAccepted(why) => {
                write!(f, "the verifier did not accept the bundle: {why}")
            }
            AdmitRefusal::EndsElsewhere => {
                f.write_str("the bundle's chain does not end at the given tip")
            }
        }
    }
}

/// What an admission came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admission {
    /// The group is served from here on.
    Admitted {
        /// Rows written: one for each entry of the chain.
        rows: u64,
        /// Whether the state at the admitted tip names this witness's key.
        /// When it does not, the witness serves the group and signs nothing
        /// for it until an entry that names its key is delivered.
        in_office: bool,
        /// Whether the bundle held a receipt under this key that no row
        /// explained, which put the key into recovery.
        recovering: bool,
    },
    /// The bundle is over the cap, is not canonical CBOR, or is not a
    /// `LogBundle`. Nothing was read out of it and nothing was written.
    NotWellFormed,
    /// The bundle was read and not admitted. No group or row was written.
    Refused {
        why: AdmitRefusal,
        /// As in [`Admission::Admitted`]: that write stands.
        recovering: bool,
    },
}

/// What `status` prints.
#[derive(Clone, Debug)]
pub struct Status {
    pub key: Key,
    /// `None` when the register has no record of the key.
    pub recovering: Option<bool>,
    pub groups: i64,
    pub events: Vec<store::Event>,
}

impl Witness {
    /// A command that writes refuses a database on which a commit does not
    /// survive a crash, as the mount does.
    async fn durable(&self) -> Result<(), AdminError> {
        let found = match &self.settings {
            Some(s) => s.clone(),
            None => DbSettings::read(&self.pool).await?,
        };
        found
            .unsafe_reason()
            .map_or(Ok(()), |why| Err(AdminError::Unsafe(why)))
    }

    /// Admit a group (profile 6.3): the operator gives its XID, a bundle of
    /// its whole settled chain, and the tip the group's owners gave them.
    pub async fn admit(
        &self,
        xid: &[u8; 32],
        bundle: &[u8],
        tip_seq: u64,
        tip_entry: &[u8; 32],
        cap: u64,
    ) -> Result<Admission, AdminError> {
        self.durable().await?;
        let mut tx = self.pool.begin().await?;
        store::durable_commit(&mut tx).await?;
        self.enrol_loaded(&mut tx).await?;
        store::lock_group(&mut tx, xid).await?;

        // The verifier's verdict from the operator's tip and nothing else.
        let given = StoredTip {
            seq: tip_seq,
            entry_hash: *tip_entry,
        };
        let from = Stored {
            tip: Some(given),
            ..Stored::default()
        };
        let outcome = verify(&Input {
            xid: *xid,
            bundle,
            stored: Some(&from),
            now: self.now(),
            nonce: None,
            grant: None,
            cap: Some(cap),
        });
        if let Verdict::Reject(r) = &outcome.verdict
            && matches!(
                r.reason,
                Reason::BundleTooLarge | Reason::BundleEncoding | Reason::BundleShape
            )
        {
            return Ok(Admission::NotWellFormed);
        }
        let Some(raw) = RawBundle::from_bytes(bundle) else {
            return Ok(Admission::NotWellFormed);
        };

        // Rule 11: every `Settled` of a well-formed bundle is inspected,
        // whatever the verdict. A recovery it starts is written in this
        // transaction and commits with the rows, or alone.
        let mut recovering = false;
        for settled in raw.entries.iter().chain(&raw.rival) {
            recovering |= self
                .inspect(&mut tx, xid, &settled.op, &settled.receipt)
                .await?;
        }
        let refuse = |why| Admission::Refused { why, recovering };
        macro_rules! refused {
            ($why:expr) => {{
                if recovering {
                    tx.commit().await?;
                }
                return Ok(refuse($why));
            }};
        }

        if store::record(&mut tx, xid).await?.is_some() {
            refused!(AdmitRefusal::Served);
        }
        match &outcome.verdict {
            Verdict::Accept(_) => {}
            Verdict::Reject(r) => {
                refused!(AdmitRefusal::NotAccepted(format!(
                    "reject: {}",
                    r.reason.name()
                )))
            }
            other => refused!(AdmitRefusal::NotAccepted(other.name().to_owned())),
        }

        // The chain the rows will hold: every entry, replayed whole, ending
        // at the given tip.
        let mut chain = Vec::with_capacity(raw.entries.len());
        let mut entries = Vec::with_capacity(raw.entries.len());
        for settled in &raw.entries {
            let keys = settled
                .keys
                .iter()
                .map(|k| Key::decode(k).ok())
                .collect::<Option<Vec<Key>>>();
            let (Some(keys), Ok(entry)) = (keys, Entry::decode(&settled.op)) else {
                refused!(AdmitRefusal::NotAccepted(
                    "the chain does not replay".into()
                ));
            };
            chain.push((settled.op.clone(), keys));
            entries.push(entry);
        }
        let hashes: Vec<&[u8]> = entries.iter().map(|e| e.entry_hash.as_slice()).collect();
        let Some(states) = replay_whole(xid, &chain, &hashes) else {
            refused!(AdmitRefusal::NotAccepted(
                "the chain does not replay".into()
            ));
        };
        let ends_at_tip = states
            .last()
            .is_some_and(|last| last.seq == tip_seq && last.entry_hash() == tip_entry);
        if !ends_at_tip {
            refused!(AdmitRefusal::EndsElsewhere);
        }

        // The record is the verifier's, with the tip at the admitted chain's
        // end. An accepted head is kept.
        let mut record = outcome.stored;
        record.tip = Some(given);
        store::insert_group(&mut tx, xid, &record.encode(), "admitted").await?;
        for (at, (settled, entry)) in raw.entries.iter().zip(&entries).enumerate() {
            // The key that settled an entry is the one the state before it
            // names; the founding entry's is the one it names itself.
            let Some(policy) = states.get(at.saturating_sub(1)).map(|s| &s.state.policy) else {
                refused!(AdmitRefusal::NotAccepted(
                    "the chain does not replay".into()
                ));
            };
            let exit = settled.receipt.by == By::Exit;
            let signer = if exit {
                policy.exit.clone()
            } else {
                Some(policy.witness.clone())
            };
            let Some(signer) = signer else {
                refused!(AdmitRefusal::NotAccepted(
                    "the chain does not replay".into()
                ));
            };
            let own = !exit && signer == self.key;
            store::insert_row(
                &mut tx,
                store::NewRow {
                    xid,
                    seq: at as u64,
                    entry_hash: &entry.entry_hash,
                    parent: entry.parent.as_ref(),
                    time: settled.receipt.time,
                    signer: &signer.encoded(),
                    exit,
                    own,
                    receipt: (!own).then_some(&settled.receipt.sig),
                    op: &settled.op,
                    keys: &super::keys_column(&settled.keys),
                },
            )
            .await?;
        }
        let in_office = states
            .last()
            .is_some_and(|s| s.state.policy.witness == self.key);
        tx.commit().await?;
        Ok(Admission::Admitted {
            rows: entries.len() as u64,
            in_office,
            recovering,
        })
    }

    /// Put the key into recovery (profile 6.10): the operator knows of a
    /// reason the software cannot see, such as a restored database.
    pub async fn start_recovery(&self, note: Option<&str>) -> Result<(), AdminError> {
        self.durable().await?;
        let mut tx = self.pool.begin().await?;
        store::durable_commit(&mut tx).await?;
        self.enrol_loaded(&mut tx).await?;
        store::set_recovering(&mut tx, &self.key_bytes, true).await?;
        store::insert_event(&mut tx, &self.key_bytes, "started", "operator", note).await?;
        tx.commit().await?;
        Ok(())
    }

    /// End recovery. The operator states both things the software cannot
    /// check; without both, nothing changes.
    pub async fn end_recovery(
        &self,
        register_complete: bool,
        sole_signer: bool,
        note: Option<&str>,
    ) -> Result<(), AdminError> {
        if !(register_complete && sole_signer) {
            return Err(AdminError::StatementsMissing);
        }
        self.durable().await?;
        let mut tx = self.pool.begin().await?;
        store::durable_commit(&mut tx).await?;
        self.enrol_loaded(&mut tx).await?;
        store::set_recovering(&mut tx, &self.key_bytes, false).await?;
        store::insert_event(&mut tx, &self.key_bytes, "ended", "operator", note).await?;
        tx.commit().await?;
        Ok(())
    }

    /// The key, whether it is in recovery, how many groups are served, and
    /// the recovery events. Reads only; runs on any database.
    pub async fn status(&self) -> Result<Status, AdminError> {
        let mut conn = self.pool.acquire().await?;
        Ok(Status {
            key: self.key.clone(),
            recovering: store::recovering(&mut conn, &self.key_bytes).await?,
            groups: store::count_groups(&mut conn).await?,
            events: store::events(&mut conn, &self.key_bytes).await?,
        })
    }
}
