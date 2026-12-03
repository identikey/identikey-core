//! With no argument: prints, as `name=hex` lines, the values `gen_vectors.py`
//! recomputes or pins. With `sign`: signs the payloads `gen_vectors.py
//! --pq-requests` prints. Every key here comes from a published or fixed
//! test seed.
//!
//! - RFC 8032 section 7.1 test 1 is the Ed25519 control key.
//! - ML-DSA-87 keys come from `keygen_from_seed` over the 32 bytes
//!   SHA-256("identikey native-identity-history test vector: " || label).

use bc_components::{Ed25519PublicKey, MLDSAPublicKey, SigningPublicKey, MLDSA, XID};
use dcbor::prelude::*;
use bc_components::{PublicKeys, EncapsulationPublicKey, X25519PublicKey, XIDProvider};
use bc_xid::{XIDDocument, XIDInceptionKeyOptions, XIDGenesisMarkOptions};
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use sha2::{Digest, Sha256};

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn seed(label: &str) -> [u8; 32] {
    sha256(format!("identikey native-identity-history test vector: {label}").as_bytes())
}

fn put(name: &str, bytes: &[u8]) {
    println!("{name}={}", hex::encode(bytes));
}

/// `sign`: read `label payload-hex` lines, print `sig label sha256(payload) signature`.
/// The signature is checked before it is printed.
fn sign_requests() {
    use std::io::BufRead;
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut parts = line.split_whitespace();
        let (Some(label), Some(payload)) = (parts.next(), parts.next()) else { continue };
        let payload = hex::decode(payload).unwrap();
        let (pk, sk) = ml_dsa_87::KG::keygen_from_seed(&seed(label));
        let sig = sk
            .try_sign_with_seed(&seed(&format!("{label} signing")), &payload, b"")
            .unwrap();
        assert!(pk.verify(&payload, &sig, b""));
        println!("sig {label} {} {}", hex::encode(sha256(&payload)), hex::encode(sig));
    }
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("sign") {
        return sign_requests();
    }
    bc_components::register_tags();

    // --- Ed25519 inception key ------------------------------------------
    let sk: [u8; 32] =
        hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .unwrap()
            .try_into()
            .unwrap();
    let pk = ed25519_dalek::SigningKey::from_bytes(&sk).verifying_key().to_bytes();
    put("ed25519.public", &pk);

    let bc_key = SigningPublicKey::from_ed25519(Ed25519PublicKey::from_data(pk));
    let tagged = bc_key.to_cbor_data();
    put("ed25519.bc_tagged_cbor", &tagged);
    put("ed25519.bc_xid", XID::new(&bc_key).data());
    let public_keys = PublicKeys::new(bc_key.clone(),
        EncapsulationPublicKey::X25519(X25519PublicKey::from_data([9u8; 32])));
    let doc = XIDDocument::new(XIDInceptionKeyOptions::PublicKeys(public_keys),
        XIDGenesisMarkOptions::None);
    assert_eq!(doc.xid(), XID::new(&bc_key));
    put("ed25519.document_xid", doc.xid().data());
    put("ed25519.sha256_of_tagged", &sha256(&tagged));

    // The three hashes that are not the XID.
    put("ed25519.wallet_fingerprint_blake3_raw", blake3::hash(&pk).as_bytes());
    let mut auth_map = vec![0xa2, 0x63];
    auth_map.extend(b"alg");
    auth_map.push(0x67);
    auth_map.extend(b"ed25519");
    auth_map.push(0x63);
    auth_map.extend(b"key");
    auth_map.extend([0x58, 0x20]);
    auth_map.extend(pk);
    put("ed25519.auth_map_cbor", &auth_map);
    put("ed25519.auth_fingerprint_blake3_map", blake3::hash(&auth_map).as_bytes());
    put("ed25519.sha256_of_auth_map_NOT_THE_XID", &sha256(&auth_map));

    // --- ML-DSA-87 control key ------------------------------------------
    for label in ["pq-control-1", "pq-control-2"] {
        let (pq_pk, pq_sk) = ml_dsa_87::KG::keygen_from_seed(&seed(label));
        let pq_bytes = pq_pk.clone().into_bytes();
        println!("{label}.seed={}", hex::encode(seed(label)));
        println!("{label}.public_len={}", pq_bytes.len());
        put(&format!("{label}.public_sha256"), &sha256(&pq_bytes));
        put(&format!("{label}.public"), &pq_bytes);

        // What bc-components would hash if this key were an inception key.
        let bc_pq = SigningPublicKey::MLDSA(
            MLDSAPublicKey::from_bytes(MLDSA::MLDSA87, &pq_bytes).unwrap(),
        );
        let tagged = bc_pq.to_cbor_data();
        put(&format!("{label}.bc_tagged_prefix"), &tagged[..12]);
        println!("{label}.bc_tagged_len={}", tagged.len());
        put(&format!("{label}.bc_xid_if_inception"), XID::new(&bc_pq).data());

        // A deterministic signature over a fixed message, empty context.
        let msg = b"identikey native-identity-history crosscheck message";
        let sig = pq_sk
            .try_sign_with_seed(&seed(&format!("{label} signing")), msg, b"")
            .unwrap();
        assert!(pq_pk.verify(msg, &sig, b""));
        println!("{label}.sig_len={}", sig.len());
        put(&format!("{label}.sig_sha256"), &sha256(&sig));
    }
}
