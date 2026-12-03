//! The server's side of the group witness (`identikey-groups::witness`):
//! where its key comes from, what the operator holds besides it, and the
//! `identikey-server group-witness …` commands.

use std::path::Path;
use std::sync::Arc;

use axum::Router;
use identikey_groups::wire;
use identikey_groups::witness::{
    self, Admission, BoxFuture, Custodian, CustodyError, DEFAULT_ADMIT_CAP, Key, Witness,
};
use identikey_keys::KeysStore;
use identikey_oidc::Provider;

use crate::BoxError;

/// What the operator holds outside the witness (profile 10.1): the OP's
/// signing keys, and the signing key of every hosted account whose key the
/// service holds. A key that is in neither list is not reported.
pub struct ServerCustodian {
    store: KeysStore,
    provider: Arc<Provider>,
}

impl ServerCustodian {
    pub fn new(store: KeysStore, provider: Arc<Provider>) -> ServerCustodian {
        ServerCustodian { store, provider }
    }

    /// The Ed25519 keys the JWKS publishes.
    fn op_keys(&self) -> Result<Vec<[u8; 32]>, CustodyError> {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        let jwks: serde_json::Value = serde_json::from_str(&self.provider.jwks_json())
            .map_err(|e| CustodyError(e.to_string()))?;
        let keys = jwks
            .get("keys")
            .and_then(|k| k.as_array())
            .ok_or_else(|| CustodyError("the JWKS has no keys".into()))?;
        let mut held = Vec::new();
        for key in keys {
            if key.get("crv").and_then(|c| c.as_str()) != Some("Ed25519") {
                continue;
            }
            let x = key
                .get("x")
                .and_then(|x| x.as_str())
                .and_then(|x| URL_SAFE_NO_PAD.decode(x).ok())
                .and_then(|x| <[u8; 32]>::try_from(x).ok())
                .ok_or_else(|| CustodyError("an Ed25519 JWK without a 32-byte x".into()))?;
            held.push(x);
        }
        Ok(held)
    }
}

impl Custodian for ServerCustodian {
    fn held<'a>(&'a self, keys: &'a [Key]) -> BoxFuture<'a, Result<Vec<Key>, CustodyError>> {
        Box::pin(async move {
            let mut ours = self.op_keys()?;
            ours.extend(
                self.store
                    .managed_ed25519_publics()
                    .await
                    .map_err(|e| CustodyError(e.to_string()))?,
            );
            Ok(keys
                .iter()
                .filter(|key| ours.iter().any(|held| Key::Ed25519(*held) == **key))
                .cloned()
                .collect())
        })
    }
}

/// A new seed from the system's entropy, for a first boot.
fn new_seed() -> Option<[u8; 32]> {
    Some(*bc_components::Ed25519PrivateKey::new().data())
}

/// Mount the witness for the server: load or create its key and enrol it.
/// Any failure here fails boot.
pub async fn mount(
    pool: sqlx::PgPool,
    key_env: Option<&str>,
    data_dir: &Path,
    custodian: Arc<dyn Custodian>,
) -> Result<Witness, BoxError> {
    let source = witness::key_source(key_env, data_dir, Some(&new_seed))?;
    Ok(Witness::mount(pool, source, None)
        .await?
        .with_custodian(custodian))
}

/// Mount the group witness (`identikey-group-service-v1`, witness role)
/// under `/group-witness` when `IDENTIKEY_GROUP_WITNESS=1` gave one.
/// Without it the base path and everything under it are 404, never the
/// static fallback, and no witness table is read or written.
pub fn with_group_witness(app: Router, witness: Option<Witness>) -> Router {
    match witness {
        Some(witness) => app.merge(witness.router()),
        None => app.merge(witness::off_router()),
    }
}

const USAGE: &str = "usage: identikey-server group-witness <command>
  admit --xid <base58> --bundle <file> --tip-seq <n> --tip-entry <base58> [--max-bytes <n>]
  start-recovery [--note <text>]
  end-recovery --register-complete --sole-signer [--note <text>]
  status";

/// The value after a flag, if the flag is there.
fn value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    let at = args.iter().position(|a| a == flag)?;
    args.get(at.checked_add(1)?).map(String::as_str)
}

fn has(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

/// `identikey-server group-witness …`: the operator's commands. They need
/// `DATABASE_URL` and the witness key (the variable or the file under
/// `IDENTIKEY_DATA_DIR`), and never create a key. `Ok(false)` is a command
/// that ran and refused: the process exits non-zero.
pub async fn command(args: &[String]) -> Result<bool, BoxError> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(USAGE.into());
    };
    if !matches!(sub, "admit" | "start-recovery" | "end-recovery" | "status") {
        return Err(USAGE.into());
    }
    let url = crate::database_url(std::env::var("DATABASE_URL").ok())?;
    let data_dir = std::env::var("IDENTIKEY_DATA_DIR").unwrap_or_else(|_| ".".into());
    let source = witness::key_source(
        std::env::var(witness::KEY_ENV).ok().as_deref(),
        Path::new(&data_dir),
        None,
    )?;
    let witness::KeySource::Loaded(seed) = source else {
        return Err(witness::KeyError::Missing.into());
    };
    let store = KeysStore::connect(&url).await?;
    let witness = Witness::for_operator(store.pool().clone(), &seed, None);
    let note = value(args, "--note");
    match sub {
        "admit" => {
            let xid = value(args, "--xid").and_then(wire::bytes32_from_path);
            let tip_entry = value(args, "--tip-entry").and_then(wire::bytes32_from_path);
            let tip_seq = value(args, "--tip-seq").and_then(|n| n.parse::<u64>().ok());
            let cap = match value(args, "--max-bytes") {
                None => Some(DEFAULT_ADMIT_CAP),
                Some(n) => n.parse::<u64>().ok(),
            };
            let (Some(xid), Some(tip_entry), Some(tip_seq), Some(cap), Some(path)) =
                (xid, tip_entry, tip_seq, cap, value(args, "--bundle"))
            else {
                return Err(USAGE.into());
            };
            // The cap holds for the file too: it is not read past it.
            let size = std::fs::metadata(path)?.len();
            if size > cap {
                println!("not admitted: the bundle is {size} bytes, over the cap of {cap}");
                return Ok(false);
            }
            let bundle = std::fs::read(path)?;
            let recovery = |started: bool| {
                if started {
                    println!(
                        "the bundle held a receipt under this witness's key that the register \
                         does not explain: the key is now in recovery"
                    );
                }
            };
            match witness
                .admit(&xid, &bundle, tip_seq, &tip_entry, cap)
                .await?
            {
                Admission::Admitted {
                    rows,
                    in_office,
                    recovering,
                } => {
                    println!("admitted: {rows} rows, tip {tip_seq}");
                    if !in_office {
                        println!(
                            "notice: the state at this tip does not name this witness's key; \
                             it signs nothing for the group until an entry that names it is \
                             delivered"
                        );
                    }
                    recovery(recovering);
                    Ok(true)
                }
                Admission::NotWellFormed => {
                    println!("not admitted: the bundle is not a well-formed LogBundle");
                    Ok(false)
                }
                Admission::Refused { why, recovering } => {
                    println!("not admitted: {why}");
                    recovery(recovering);
                    Ok(false)
                }
            }
        }
        "start-recovery" => {
            witness.start_recovery(note).await?;
            println!("the witness key is in recovery");
            Ok(true)
        }
        "end-recovery" => {
            witness
                .end_recovery(
                    has(args, "--register-complete"),
                    has(args, "--sole-signer"),
                    note,
                )
                .await?;
            println!("recovery ended");
            Ok(true)
        }
        _ => {
            let status = witness.status().await?;
            if let Some(key) = status.key.ed25519_bytes() {
                println!("key {}", wire::bytes32_to_path(key));
            }
            println!(
                "recovering {}",
                match status.recovering {
                    Some(true) => "yes",
                    Some(false) => "no",
                    None => "yes (the register has no record of this key)",
                }
            );
            println!("groups {}", status.groups);
            for event in status.events {
                let xid = event
                    .xid
                    .as_deref()
                    .and_then(|x| <[u8; 32]>::try_from(x).ok())
                    .map(|x| wire::bytes32_to_path(&x));
                println!(
                    "event {} {}{}{}{}{}",
                    event.kind,
                    event.cause,
                    xid.map(|x| format!(" xid {x}")).unwrap_or_default(),
                    event.seq.map(|s| format!(" seq {s}")).unwrap_or_default(),
                    if event.seen > 1 {
                        format!(" seen {}", event.seen)
                    } else {
                        String::new()
                    },
                    event.note.map(|n| format!(" note {n}")).unwrap_or_default(),
                );
            }
            Ok(true)
        }
    }
}
