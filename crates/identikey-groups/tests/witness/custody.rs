//! The custody statement (profile 10.2).

use std::sync::Arc;

use dcbor::{CBOR, Map};
use identikey_group::{
    Key,
    scenarios::{D, M, STRANGER, key},
};
use identikey_groups::witness::{BoxFuture, Custodian, CustodyError};
use sqlx::PgPool;

use crate::{Answer, NOW, Refused, W};

/// An operator that holds these keys outside the witness.
struct Holding(Vec<Key>);

impl Custodian for Holding {
    fn held<'a>(&'a self, keys: &'a [Key]) -> BoxFuture<'a, Result<Vec<Key>, CustodyError>> {
        Box::pin(async move {
            Ok(keys
                .iter()
                .filter(|k| self.0.contains(k))
                .cloned()
                .collect())
        })
    }
}

struct Failing;

impl Custodian for Failing {
    fn held<'a>(&'a self, _keys: &'a [Key]) -> BoxFuture<'a, Result<Vec<Key>, CustodyError>> {
        Box::pin(async { Err(CustodyError("the account store is down".into())) })
    }
}

fn request(keys: &[Key]) -> Vec<u8> {
    let mut m = Map::new();
    m.insert(
        "keys",
        CBOR::from(keys.iter().map(Key::to_cbor).collect::<Vec<_>>()),
    );
    CBOR::from(m).to_cbor_data()
}

fn held(answer: &Answer) -> Vec<Key> {
    answer
        .get("held")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|k| Key::from_cbor(k).unwrap())
        .collect()
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn custody_subset(pool: PgPool) {
    let plain = W::new(pool).await;
    // M is the managed key of a hosted account.
    let w = plain.rebuilt(
        plain
            .witness
            .clone()
            .with_custodian(Arc::new(Holding(vec![key(M), key(77)]))),
    );
    let asked = [key(STRANGER), w.key(), key(D), key(M)];
    let first = w.post("/custody", request(&asked)).await;
    first.ok(200);
    assert_eq!(held(&first), [w.key(), key(M)]);
    assert_eq!(first.uint("time"), Some(NOW));

    w.witness.start_recovery(None).await.unwrap();
    let during = w.post("/custody", request(&asked)).await;
    during.ok(200);
    assert_eq!(held(&during), [w.key(), key(M)]);

    // Nothing the operator holds: an empty list, not an error.
    let none = w.post("/custody", request(&[key(STRANGER)])).await;
    none.ok(200);
    assert!(held(&none).is_empty());

    // 2,049 keys are a full roster and an exit key; one more is refused.
    let many: Vec<Key> = (0..2_050u32)
        .map(|n| {
            let mut bytes = [0u8; 32];
            bytes[..4].copy_from_slice(&n.to_be_bytes());
            Key::Ed25519(bytes)
        })
        .collect();
    w.post("/custody", request(&many)).await.is("malformed");
    w.post("/custody", request(&many[..2_049])).await.ok(200);
    // And the request is closed.
    w.post("/custody", request(&[])).await.is("malformed");
    let mut extra = Map::new();
    extra.insert("keys", CBOR::from(vec![w.key().to_cbor()]));
    extra.insert("x", 1u64);
    w.post("/custody", CBOR::from(extra).to_cbor_data())
        .await
        .is("malformed");
    let mut not_keys = Map::new();
    not_keys.insert("keys", CBOR::from(vec![CBOR::from(1u64)]));
    w.post("/custody", CBOR::from(not_keys).to_cbor_data())
        .await
        .is("malformed");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn custodian_fails(pool: PgPool) {
    let plain = W::new(pool).await;
    let w = plain.rebuilt(plain.witness.clone().with_custodian(Arc::new(Failing)));
    w.post("/custody", request(&[w.key()]))
        .await
        .is("unavailable");
    // With no custodian the witness answers for its own key.
    let own = plain
        .post("/custody", request(&[plain.key(), key(M)]))
        .await;
    own.ok(200);
    assert_eq!(held(&own), [plain.key()]);
}
