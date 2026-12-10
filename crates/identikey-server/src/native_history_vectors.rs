//! Generator and check for the protocol vectors of
//! `identikey-native-history-service-v1`.
//!
//! Every byte string in the file is produced here, from fixed seeds, by
//! the verifier and by this host's real routes. The test compares what it
//! generates with `../identikey-protocol/docs/standards/vectors/
//! native-history-service-v1/native-history-service-v1.json` (or under
//! `IDENTIKEY_PROTOCOL`). With `NATIVE_HISTORY_VECTORS_WRITE=1` it writes
//! the file instead, and fails, so a run that wrote its own expectations
//! is never a pass. With no protocol checkout beside this one it fails.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "panicking on failure is the assertion in a test"
)]

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::Request;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use identikey_auth::browser_approval::{
    ApprovalPublicKey, ApprovalSignature, ApprovalTranscript, ApprovalUse, sign_approval,
    verify_approval,
};
use identikey_auth::key::{ClassicalPublicKey, ClassicalSignature};
use identikey_auth::native_state::NativeState;
use identikey_auth::{ClassicalAlg, SoftwareSigner};
use identikey_keys::Xid;
use identikey_keys::native_authority::NativeAuthority;
use serde_json::{Value as Json, json};
use sqlx::PgPool;

use super::native_history::{
    Bundle, ProofRequest, Signed, SyncProof, TicketProof, declared_set, post_body, sync_body,
};
use super::native_history_tests::{
    Answer, BASE_A, BASE_B, Ident, URI_EDGES, URI_TABLE, call, document, handoff, host_with, loose, public,
    send,
};

const BASE_C: &str = "https://host-c.native-history.test";

fn hx(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn signed_json(rec: &Signed) -> Json {
    json!({
        "record": hx(&rec.record),
        "sigs": rec.sigs.iter().map(|s| json!({ "alg": s.alg, "sig": hx(&s.sig) })).collect::<Vec<_>>(),
        "digest": hx(&rec.digest()),
    })
}

fn bundle(id: &Ident, chain: &[Signed], other: &[Signed], doc: Option<&[u8]>) -> Bundle {
    Bundle {
        xid: id.xid,
        chain: chain.to_vec(),
        other: other.to_vec(),
        head: chain.last().unwrap().digest(),
        document: doc.map(<[u8]>::to_vec),
    }
}

/// Observes records in order on an empty state.
fn replay(records: &[&Signed]) -> (Vec<String>, NativeState) {
    let mut state = NativeState::new();
    let outcomes = records
        .iter()
        .map(|r| state.observe(&r.record, &r.sigs, true))
        .collect();
    (outcomes, state)
}

fn answer_json(answer: &Answer) -> Json {
    let mut out = json!({ "status": answer.status.as_u16(), "body": hx(&answer.body) });
    if !answer.outcome().is_empty() {
        out["outcome"] = json!(answer.outcome());
    }
    if let Some(retry) = answer.headers.get("retry-after") {
        out["retry_after"] = json!(retry.to_str().unwrap());
    }
    out
}

struct Material {
    id: Ident,
    /// Records 1 to 4.
    prefix: Vec<Signed>,
    a: Signed,
    b: Signed,
    c: Signed,
    handoff_at_5: Signed,
    after_handoff: Signed,
    moved_doc: Vec<u8>,
}

fn material() -> Material {
    let mut id = Ident::new(1, &[BASE_A, BASE_B, BASE_C]);
    id.extend(3);
    let prefix = id.chain.clone();
    let moved_doc = document(&id.xid, &[BASE_B, BASE_C, "https://host-d.native-history.test"]);
    let a = id.next(&moved_doc);
    let b = id.rival(5, 1);
    let c = id.rival(5, 2);
    let handoff_at_5 = handoff(&id.control, 5, id.head());
    let after_handoff = id.rival(5, 3);
    Material {
        id,
        prefix,
        a,
        b,
        c,
        handoff_at_5,
        after_handoff,
        moved_doc,
    }
}

fn uris() -> Json {
    let rows: Vec<Json> = URI_TABLE
        .iter()
        .chain(URI_EDGES)
        .map(|(uri, want)| match want {
            Ok(normal) => json!({ "uri": uri, "valid": true, "compared_as": normal }),
            Err(why) => json!({ "uri": uri, "valid": false, "reason": why }),
        })
        .collect();
    let sets: Vec<(Vec<&str>, &str)> = vec![
        (vec![BASE_A, BASE_B], "ok"),
        (vec![BASE_A, BASE_B, BASE_C], "ok"),
        (vec![BASE_A], "count"),
        (
            vec![BASE_A, BASE_B, BASE_C, "https://d.example", "https://e.example", "https://f.example"],
            "count",
        ),
        (vec![BASE_A, "https://HOST-A.native-history.test/other"], "duplicate-host"),
        (vec![BASE_A, "http://host-b.native-history.test"], "scheme"),
    ];
    let sets: Vec<Json> = sets
        .iter()
        .map(|(set, want)| {
            let got = declared_set(set).map(|_| "ok").unwrap_or_else(|why| why);
            assert_eq!(got, *want);
            json!({ "uris": set, "result": want })
        })
        .collect();
    json!({
        "note": "A reader counts an entry that is not valid as a declared host that never answers. A writer refuses the set.",
        "single": rows,
        "sets": sets,
    })
}

fn order(m: &Material) -> Json {
    let p: Vec<&Signed> = m.prefix.iter().collect();
    let mut rows = Vec::new();
    let mut run = |name: &str, held: Vec<&Signed>, sent: Vec<(&str, &Signed)>, forbidden: bool| {
        let mut all = held.clone();
        all.extend(sent.iter().map(|(_, r)| *r));
        let (outcomes, state) = replay(&all);
        let summary = state.summary(true);
        rows.push(json!({
            "name": name,
            "host_holds": held.len(),
            "sent": sent.iter().zip(&outcomes[held.len()..]).map(|((label, rec), outcome)| json!({
                "record": label, "digest": hx(&rec.digest()), "outcome": outcome,
            })).collect::<Vec<_>>(),
            "status_after": summary.status,
            "head_seq_after": summary.head_seq,
            "evidence_after": summary.evidence.len(),
            "a_publisher_may_produce_this": !forbidden,
        }));
    };
    fn join<'a>(p: &[&'a Signed], extra: &[&'a Signed]) -> Vec<&'a Signed> {
        let mut v = p.to_vec();
        v.extend_from_slice(extra);
        v
    }
    run("prefix-and-a, then b", join(&p, &[&m.a]), vec![("b", &m.b)], false);
    run("prefix-and-a, then b, then c", join(&p, &[&m.a]), vec![("b", &m.b), ("c", &m.c)], false);
    run("prefix-and-b, then a", join(&p, &[&m.b]), vec![("a", &m.a)], false);
    run("prefix-a-b, then b again", join(&p, &[&m.a, &m.b]), vec![("b", &m.b)], false);
    run(
        "prefix only, then a rival: accepted. Section 8 forbids a publisher to send it",
        join(&p, &[]),
        vec![("b", &m.b)],
        true,
    );
    run("records 1 to 3, then a", p[..3].to_vec(), vec![("a", &m.a)], true);
    run("prefix, then the handoff", join(&p, &[]), vec![("handoff", &m.handoff_at_5)], false);
    run(
        "prefix and the handoff, then a record at 5",
        join(&p, &[&m.handoff_at_5]),
        vec![("after-handoff", &m.after_handoff)],
        false,
    );
    run(
        "prefix-a-b (conflict), then a handoff at 6: frozen",
        join(&p, &[&m.a, &m.b]),
        vec![("handoff-at-6", &handoff(&m.id.control, 6, m.a.digest()))],
        true,
    );
    json!({
        "note": "Each row observes the held records on an empty state, then the sent records in order. `a`, `b`, `c` are three correctly signed records at sequence 5.",
        "records": {
            "prefix": m.prefix.iter().map(signed_json).collect::<Vec<_>>(),
            "a": signed_json(&m.a), "b": signed_json(&m.b), "c": signed_json(&m.c),
            "handoff": signed_json(&m.handoff_at_5),
            "after-handoff": signed_json(&m.after_handoff),
        },
        "rows": rows,
    })
}

/// The `xid` field of a record, read from its canonical bytes.
fn record_xid(record: &[u8]) -> Option<[u8; 32]> {
    let Some(super::native_history::Value::Map(map)) = super::native_history::Value::canonical(record) else {
        return None;
    };
    map.iter().find(|(k, _)| k == "xid").and_then(|(_, v)| match v {
        super::native_history::Value::Bytes(b) => b.as_slice().try_into().ok(),
        _ => None,
    })
}

fn evidence_sets(m: &Material) -> Json {
    let p = &m.prefix;
    let mut sets = Vec::new();
    let mut add = |name: &str, shape: &str, chain: Vec<Signed>, other: Vec<Signed>, valid: bool, why: &str| {
        let all: Vec<&Signed> = chain.iter().chain(other.iter()).collect();
        let (outcomes, state) = replay(&all);
        let status = state.summary(true).status;
        let chain_ok = outcomes[..chain.len()].iter().all(|o| o == "accepted");
        let other_ok = !other.is_empty()
            && outcomes[chain.len()..]
                .iter()
                .all(|o| matches!(o.as_str(), "conflict" | "retained" | "superseded"));
        // Every record's xid is the held XID. It is read from the record
        // bytes, not taken from the replay.
        let held_xid = all.iter().all(|r| record_xid(&r.record) == Some(m.id.xid));
        let computed =
            chain_ok && other_ok && held_xid && matches!(status.as_str(), "conflict" | "superseded");
        assert_eq!(computed, valid, "{name}");
        sets.push(json!({
            "name": name, "shape": shape, "valid": valid, "why": why,
            "chain": chain.iter().map(signed_json).collect::<Vec<_>>(),
            "other": other.iter().map(signed_json).collect::<Vec<_>>(),
            "outcomes": outcomes,
            "final_status": status,
        }));
    };
    let with = |extra: &[&Signed]| -> Vec<Signed> {
        let mut v = p.clone();
        v.extend(extra.iter().map(|r| (*r).clone()));
        v
    };
    add("two-chains-fork", "A", with(&[&m.a]), vec![m.b.clone()], true, "");
    add("rival-in-other", "B", with(&[&m.a]), vec![m.c.clone()], true, "");
    add("rival-below-the-head", "B", p[..2].to_vec(), vec![m.id.rival(2, 7)], true, "");
    add("handoff-in-other", "C", with(&[]), vec![m.handoff_at_5.clone()], true, "final status superseded");
    add(
        "record-after-handoff",
        "D",
        with(&[]),
        vec![m.handoff_at_5.clone(), m.after_handoff.clone()],
        true,
        "",
    );
    add("held-against-agreed", "E", with(&[&m.b]), vec![m.a.clone()], true, "");
    add("genesis-rival", "A", p[..1].to_vec(), vec![m.id.rival(1, 7)], true, "f = 1");
    let mut flipped = m.b.clone();
    flipped.sigs[0].sig[0] ^= 1;
    add("flipped-signature", "A", with(&[&m.a]), vec![flipped], false, "an `other` record is rejected");
    add(
        "unlinked-other",
        "A",
        p[..3].to_vec(),
        vec![m.b.clone()],
        false,
        "an `other` record is unlinked: its parent is not in `chain`",
    );
    add(
        "would-be-accepted",
        "A",
        with(&[]),
        vec![m.b.clone()],
        false,
        "the `other` record is accepted on the supporting chain, so it is an extension and not evidence",
    );
    add("duplicate-in-other", "B", with(&[&m.a]), vec![m.a.clone()], false, "a set holds nothing twice");
    add("empty-other", "A", with(&[&m.a]), vec![], false, "`other` is empty");
    // A coherent set of another identity: every replay rule holds, and it
    // is still not evidence about the held XID.
    let mut foreign = Ident::new(7, &[BASE_A, BASE_B]);
    foreign.extend(1);
    add(
        "foreign-identity",
        "A",
        foreign.chain.clone(),
        vec![foreign.rival(2, 1)],
        false,
        "the records verify, and their xid is not the held XID",
    );
    let mut bad_chain = with(&[&m.a]);
    bad_chain[2].sigs[0].sig[0] ^= 1;
    add("bad-supporting-chain", "A", bad_chain, vec![m.b.clone()], false, "a `chain` record is not accepted");
    json!({
        "note": "A set is valid when, on an empty state, every `chain` record is accepted, every `other` record is conflict, retained, or superseded, `other` is not empty, the final status is conflict or superseded, and every record's xid is the held XID (identity.xid).",
        "sets": sets,
    })
}

fn reader(m: &Material) -> Json {
    let id = &m.id;
    let doc = Some(id.doc.as_slice());
    let b = |chain: &[Signed], other: &[Signed], doc: Option<&[u8]>| hx(&bundle(id, chain, other, doc).to_bytes());
    let full = |extra: &[&Signed]| -> Vec<Signed> {
        let mut v = m.prefix.clone();
        v.extend(extra.iter().map(|r| (*r).clone()));
        v
    };
    let ok = |hexed: String| json!({ "status": 200, "body": hexed });
    let not_served = || json!({ "status": 404 });
    let silent = || json!({ "no_answer": true });
    let head = |chain: &[Signed]| hx(&chain.last().unwrap().digest());
    let held_1 = b(&m.prefix[..1], &[], doc);
    let held_4 = b(&m.prefix, &[], doc);
    let two = [BASE_A, BASE_B];
    let three = [BASE_A, BASE_B, BASE_C];
    let two_doc = document(&id.xid, &two);
    let _ = two_doc;
    let cases = vec![
        json!({ "name": "two-votes-agree", "held": held_1,
            "replies": { BASE_A: ok(b(&m.prefix, &[], doc)), BASE_B: ok(b(&m.prefix, &[], doc)), BASE_C: silent() },
            "expect": { "result": "fresh", "head": head(&m.prefix), "votes": 2 } }),
        json!({ "name": "one-vote-is-unavailable", "held": held_1,
            "replies": { BASE_A: ok(b(&m.prefix, &[], doc)), BASE_B: silent(), BASE_C: not_served() },
            "expect": { "result": "unavailable", "why": "fewer than two votes; a 404 is a silent host" } }),
        json!({ "name": "one-host-stale", "held": held_1,
            "replies": { BASE_A: ok(b(&m.prefix[..2], &[], doc)), BASE_B: ok(b(&m.prefix, &[], doc)), BASE_C: silent() },
            "expect": { "result": "fresh", "head": head(&m.prefix), "votes": 2, "why": "the longer chain; the shorter vote still counts" } }),
        json!({ "name": "hosts-behind-the-held-tip", "held": held_4,
            "replies": { BASE_A: ok(b(&m.prefix[..2], &[], doc)), BASE_B: ok(b(&m.prefix[..2], &[], doc)), BASE_C: silent() },
            "expect": { "result": "unpublished-records", "why": "the agreed chain is a strict prefix of the held chain; the held head is never rewound" } }),
        json!({ "name": "fork-past-tip", "held": held_1,
            "replies": { BASE_A: ok(b(&full(&[&m.a]), &[], Some(&m.moved_doc))), BASE_B: ok(b(&full(&[&m.b]), &[], doc)), BASE_C: silent() },
            "expect": { "result": "conflict", "sets": [ { "shape": "A",
                "chain": full(&[&m.a]).iter().map(|r| hx(&r.digest())).collect::<Vec<_>>(),
                "other": [hx(&m.b.digest())] } ] } }),
        json!({ "name": "same-chain-remote-rival", "held": held_4,
            "replies": { BASE_A: ok(b(&full(&[&m.a]), &[], Some(&m.moved_doc))), BASE_B: ok(b(&full(&[&m.a]), &[m.b.clone()], Some(&m.moved_doc))), BASE_C: silent() },
            "expect": { "result": "conflict", "sets": [ { "shape": "B",
                "chain": full(&[&m.a]).iter().map(|r| hx(&r.digest())).collect::<Vec<_>>(),
                "other": [hx(&m.b.digest())] } ] } }),
        json!({ "name": "one-reply-with-evidence", "held": held_1,
            "replies": { BASE_A: silent(), BASE_B: ok(b(&full(&[&m.a]), &[m.b.clone()], Some(&m.moved_doc))), BASE_C: silent() },
            "expect": { "result": "conflict", "why": "evidence is found before votes are counted; one reply is enough",
                "sets": [ { "shape": "B",
                    "chain": full(&[&m.a]).iter().map(|r| hx(&r.digest())).collect::<Vec<_>>(),
                    "other": [hx(&m.b.digest())] } ] } }),
        json!({ "name": "same-chain-remote-handoff", "held": held_4,
            "replies": { BASE_A: ok(b(&m.prefix, &[], doc)), BASE_B: ok(b(&m.prefix, &[m.handoff_at_5.clone()], doc)), BASE_C: silent() },
            "expect": { "result": "superseded", "sets": [ { "shape": "C",
                "chain": m.prefix.iter().map(|r| hx(&r.digest())).collect::<Vec<_>>(),
                "other": [hx(&m.handoff_at_5.digest())] } ] } }),
        json!({ "name": "handoff-then-record", "held": held_4,
            "replies": { BASE_A: ok(b(&m.prefix, &[m.handoff_at_5.clone(), m.after_handoff.clone()], doc)), BASE_B: silent(), BASE_C: silent() },
            "expect": { "result": "conflict", "sets": [
                { "shape": "C", "chain": m.prefix.iter().map(|r| hx(&r.digest())).collect::<Vec<_>>(),
                  "other": [hx(&m.handoff_at_5.digest())] },
                { "shape": "D", "chain": m.prefix.iter().map(|r| hx(&r.digest())).collect::<Vec<_>>(),
                  "other": [hx(&m.handoff_at_5.digest()), hx(&m.after_handoff.digest())] } ] } }),
        json!({ "name": "changed-commitment-document-withheld", "held": held_4,
            "replies": { BASE_A: ok(b(&full(&[&m.a]), &[], None)), BASE_B: ok(b(&full(&[&m.a]), &[], None)), BASE_C: silent() },
            "expect": { "result": "document-missing", "why": "the head commits to a new document and no vote carries its bytes" } }),
        json!({ "name": "relocation-followed", "held": held_4,
            "replies": { BASE_A: ok(b(&full(&[&m.a]), &[], Some(&m.moved_doc))), BASE_B: ok(b(&full(&[&m.a]), &[], Some(&m.moved_doc))), BASE_C: silent() },
            "then_the_new_set": { BASE_B: ok(b(&full(&[&m.a]), &[], Some(&m.moved_doc))), BASE_C: ok(b(&full(&[&m.a]), &[], Some(&m.moved_doc))), "https://host-d.native-history.test": silent() },
            "expect": { "result": "fresh", "head": hx(&m.a.digest()), "rounds": 2, "why": "the new document declares another set, and that set gives its own two votes" } }),
        json!({ "name": "held-against-agreed", "held": b(&full(&[&m.b]), &[], doc),
            "replies": { BASE_A: ok(b(&full(&[&m.a]), &[], Some(&m.moved_doc))), BASE_B: ok(b(&full(&[&m.a]), &[], Some(&m.moved_doc))), BASE_C: silent() },
            "then_the_new_set": { BASE_B: ok(b(&full(&[&m.a]), &[], Some(&m.moved_doc))), BASE_C: ok(b(&full(&[&m.a]), &[], Some(&m.moved_doc))), "https://host-d.native-history.test": silent() },
            "expect": { "result": "conflict", "rounds": 2, "why": "the agreed head commits to a document that declares another set, so that set gives its own two votes first (9.1 step 6). Only then is the held chain compared (9.2). Without the second round's two votes the result is unavailable and no set is built", "sets": [ { "shape": "E",
                "chain": full(&[&m.a]).iter().map(|r| hx(&r.digest())).collect::<Vec<_>>(),
                "other": [hx(&m.b.digest())] } ] } }),
        json!({ "name": "held-differs-and-document-withheld", "held": b(&full(&[&m.b]), &[], doc),
            "replies": { BASE_A: ok(b(&full(&[&m.a]), &[], None)), BASE_B: ok(b(&full(&[&m.a]), &[], None)), BASE_C: silent() },
            "expect": { "result": "document-missing", "why": "the read (9.1) ends at its step 6 before the held chain is compared (9.2). Nothing is stored and no set is kept. Supplying the document does not by itself give conflict: the read would go on to the round of the new declared set, and the held chain is compared only after that round has given its own two votes (held-against-agreed)" } }),
        json!({ "name": "reply-for-another-xid-is-not-a-reply", "held": held_1,
            "replies": { BASE_A: ok(hx(&Ident::new(2, &three).bundle().to_bytes())), BASE_B: ok(b(&m.prefix, &[], doc)), BASE_C: silent() },
            "expect": { "result": "unavailable" } }),
    ];
    json!({
        "note": "Reader cases (standard sections 9.1 and 9.2, in that order). `held` is the wallet's history file. Each reply is what one declared host returns. The declared set is read from the held document. Where the agreed head's document declares another set, `then_the_new_set` holds the replies of that set's round; a host missing from it does not answer. The expectations were written from the rules; the desktop client's tests run them.",
        "declared": three,
        "cases": cases,
    })
}

fn sync_proof_from_transcript() -> TicketProof {
    // Stands in for the ticket of steps 2 and 3: a ticket whose secret is
    // `app_secret`, attached, that issued whatever transcript is sent. A
    // live ticket has random bytes and cannot be a fixed vector; the host
    // tests run those steps against real tickets. Step 4 is real here:
    // the signature is verified by the approval standard's own rule.
    Arc::new(|request: ProofRequest| {
        Box::pin(async move {
            let signature = ApprovalSignature::Classical(ClassicalSignature {
                alg: ClassicalAlg::Ed25519,
                bytes: request.sig.clone(),
            });
            let t = verify_approval(&request.transcript, &signature).ok()?;
            (request.app_secret == [0x5e; 32]).then(|| SyncProof {
                xid: t.xid,
                ast: t.authority_state,
                key_alg: t.key.alg_tag().to_string(),
                key: t.key.bytes().to_vec(),
            })
        })
    })
}

fn transcript(tkt: u8, xid: [u8; 32], ast: [u8; 32], device: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let t = ApprovalTranscript {
        issuer: "https://provider.native-history.test".into(),
        use_for: ApprovalUse::FirstPartySession,
        request_id: [0x11; 16],
        server_random: [0x22; 32],
        ticket_id: [tkt; 16],
        bind: [0x33; 32],
        issued_at: 1_800_000_000,
        expires_at: 1_800_000_300,
        xid,
        authority_state: ast,
        key: ApprovalPublicKey::Classical(ClassicalPublicKey {
            alg: ClassicalAlg::Ed25519,
            bytes: public(device).to_vec(),
        }),
    };
    let sig = sign_approval(&SoftwareSigner::from_ed25519_seed(*device), &t)
        .unwrap()
        .bytes()
        .to_vec();
    (t.to_bytes(), sig)
}

async fn generate(pool: &PgPool) -> Json {
    let m = material();
    let id = &m.id;
    let records_path = format!("/native-history/v1/{}/records", Xid::from_bytes(id.xid));
    let xid_path = format!("/native-history/v1/{}", Xid::from_bytes(id.xid));
    let host = host_with(pool, Some(BASE_A), loose(), None).await;
    let app: &Router = &host.app;

    // Not served: five probes against a host that has never seen the XID.
    let mut junk_one = id.chain[0].clone();
    junk_one.sigs[0].sig[5] ^= 1;
    let mut junk_two = id.rival(2, 9);
    junk_two.sigs[0].sig[5] ^= 1;
    let probes = vec![
        ("a real genesis", id.chain[0].clone()),
        ("a real second record", id.chain[1].clone()),
        ("a junk record at seq 1", junk_one),
        ("a junk record at seq 2", junk_two),
        ("the head record", id.chain[3].clone()),
    ];
    let mut not_served = Vec::new();
    let mut one_answer = None;
    for (name, rec) in &probes {
        let body = post_body(rec, None);
        let answer = call(app, "POST", &records_path, body.clone()).await;
        let shown = answer_json(&answer);
        assert!(one_answer.get_or_insert(shown.clone()) == &shown);
        not_served.push(json!({ "name": name, "request": hx(&body) }));
    }
    let get_404 = call(app, "GET", &xid_path, Vec::new()).await;

    // Seeds.
    let mut seeds = Vec::new();
    let mut seed = async |name: &str, bundle: &Bundle, note: &str| {
        let body = bundle.to_bytes();
        let answer = call(app, "PUT", &xid_path, body.clone()).await;
        seeds.push(json!({ "name": name, "note": note, "request": hx(&body), "answer": answer_json(&answer) }));
        answer.outcome()
    };
    let elsewhere_doc = document(&id.xid, &[BASE_B, BASE_C]);
    let elsewhere = {
        let mut other = Ident::new(1, &[BASE_B, BASE_C]);
        other.extend(1);
        other.bundle()
    };
    let _ = elsewhere_doc;
    seed("document-does-not-name-the-host", &elsewhere, "refused before any signature is verified").await;
    let mut wrong = id.bundle();
    wrong.head = [0; 32];
    seed("head-is-not-the-last-record", &wrong, "").await;
    let mut wrong = id.bundle();
    wrong.document = Some(document(&id.xid, &[BASE_A, BASE_C]));
    seed("head-does-not-commit-to-the-document", &wrong, "").await;
    let mut wrong = id.bundle();
    wrong.chain.remove(1);
    seed("gap-in-the-sequence", &wrong, "").await;
    let mut wrong = id.bundle();
    wrong.other.push(id.rival(2, 1));
    seed("non-empty-other", &wrong, "").await;
    let mut wrong = id.bundle();
    wrong.chain[1].sigs[0].sig[0] ^= 1;
    seed("record-fails-verification", &wrong, "").await;
    assert_eq!(host.svc.ingest_calls(), 0);
    assert_eq!(seed("accepted", &id.bundle(), "the host now serves the XID").await, "seeded");
    assert_eq!(seed("accepted-again", &id.bundle(), "nothing is stored; the document is held").await, "seeded");

    // Bundles, as the host serves them.
    let served_prefix = call(app, "GET", &xid_path, Vec::new()).await;
    assert_eq!(served_prefix.body, id.bundle().to_bytes());

    // Publish rows, in an order that walks one host through the table.
    let mut publish = Vec::new();
    let mut row = async |name: &str, rec: &Signed, doc: Option<&[u8]>, want: &str| {
        let body = post_body(rec, doc);
        let answer = call(app, "POST", &records_path, body.clone()).await;
        assert_eq!(answer.outcome(), want, "{name}");
        publish.push(json!({ "name": name, "request": hx(&body), "answer": answer_json(&answer) }));
    };
    let mut bad_alg = m.a.clone();
    bad_alg.sigs[0].alg = "ed448".into();
    let mut short = m.a.clone();
    short.sigs[0].sig.pop();
    let mut forged = m.a.clone();
    forged.sigs[0].sig[0] ^= 1;
    let far = super::native_history_tests::record(&id.control, 9, Some([7; 32]), vec![], None);
    row("malformed: unknown alg (parse stage)", &bad_alg, None, "rejected:malformed").await;
    row("malformed: signature length (parse stage)", &short, None, "rejected:malformed").await;
    row("not linked: sequence past the head", &far, None, "refused:not-linked").await;
    row("rejected by the verifier", &forged, None, "rejected:missing-authorization").await;
    row("accepted, document stored", &m.a, Some(&m.moved_doc), "accepted").await;
    row("duplicate, document held", &m.a, Some(&m.moved_doc), "duplicate").await;
    row("duplicate of an older record, document-head-moved", &id.chain[0], Some(&id.doc), "duplicate").await;
    row("the same unsigned bytes with a malformed signature list", &short, None, "rejected:malformed").await;
    let changed = call(app, "GET", &xid_path, Vec::new()).await;
    row("conflict", &m.b, None, "conflict").await;
    row("retained", &m.c, None, "retained").await;
    let frozen = handoff(&id.control, 6, m.a.digest());
    row("frozen", &frozen, None, "rejected:frozen").await;
    let with_rival = call(app, "GET", &xid_path, Vec::new()).await;
    // A second identity for the handoff rows.
    let mut second = Ident::new(2, &[BASE_A, BASE_B]);
    second.extend(1);
    let second_path = format!("/native-history/v1/{}", Xid::from_bytes(second.xid));
    assert_eq!(call(app, "PUT", &second_path, second.bundle().to_bytes()).await.outcome(), "seeded");
    let bye = handoff(&second.control, 3, second.head());
    let body = post_body(&bye, None);
    let answer = call(app, "POST", &format!("{second_path}/records"), body.clone()).await;
    assert_eq!(answer.outcome(), "superseded");
    drop(row);
    publish.push(json!({ "name": "superseded (second identity)", "request": hx(&body), "answer": answer_json(&answer) }));

    // Issuer-sync, on a provider with no base.
    let provider_pool = pool.clone();
    let provider = host_with(&provider_pool, None, loose(), Some(sync_proof_from_transcript())).await;
    let mut third = Ident::new(3, &[BASE_A, BASE_B]);
    third.extend(2);
    let secret = URL_SAFE_NO_PAD.encode([0x5e; 32]);
    let mut syncs = Vec::new();
    let mut sync = async |name: &str, rule: &str, tkt: u8, ast: [u8; 32], device: &[u8; 32], chain: &[Signed], want: &str| {
        let (t, sig) = transcript(tkt, third.xid, ast, device);
        let body = sync_body(&[tkt; 16], &t, &sig, chain);
        let req = Request::builder()
            .method("POST")
            .uri("/native-history/v1/issuer-sync")
            .header("authorization", format!("Bearer {secret}"))
            .body(Body::from(body.clone()))
            .unwrap();
        let answer = send(&provider.app, req, [10, 0, 0, 1]).await;
        assert_eq!(answer.outcome(), want, "{name}");
        syncs.push(json!({ "name": name, "rule": rule, "request": hx(&body), "answer": answer_json(&answer) }));
    };
    let head = third.head();
    let mut forged = third.chain.clone();
    forged[1].sigs[0].sig[0] ^= 1;
    sync("ast-is-not-the-last-record", "step 5", 1, head, &third.device, &third.chain[..2], "not-synced").await;
    sync("gap", "step 5", 2, head, &third.device, &[third.chain[0].clone(), third.chain[2].clone()], "not-synced").await;
    sync("key-not-listed", "step 5", 3, head, &[0x4d; 32], &third.chain, "not-synced").await;
    sync("chain-does-not-verify", "step 6", 4, head, &third.device, &forged, "not-synced").await;
    assert_eq!(provider.svc.ingest_calls(), 0);
    sync("accepted", "all of 4.6", 5, head, &third.device, &third.chain, "synced").await;
    sync("second-sync-on-one-ticket", "step 4", 5, head, &third.device, &third.chain, "not-synced").await;
    sync("same-head", "step 7", 6, head, &third.device, &third.chain, "synced").await;
    sync("provider-ahead", "step 7", 7, third.chain[1].digest(), &third.device, &third.chain[..2], "not-synced").await;
    let store = NativeAuthority::new(pool.clone());
    assert_eq!(store.status(&third.xid).await.unwrap().unwrap().head_seq, 3);
    drop(sync);
    // Step 4, with fixed bytes: a signature by another key, and the first
    // case of the browser approval vectors sent as it stands (its
    // signature verifies; its XID and authority state are not this chain's).
    let mut fixed = async |name: &str, rule: &str, tkt: [u8; 16], t: Vec<u8>, sig: Vec<u8>, want: &str| {
        let body = sync_body(&tkt, &t, &sig, &third.chain);
        let req = Request::builder()
            .method("POST")
            .uri("/native-history/v1/issuer-sync")
            .header("authorization", format!("Bearer {secret}"))
            .body(Body::from(body.clone()))
            .unwrap();
        let answer = send(&provider.app, req, [10, 0, 0, 1]).await;
        assert_eq!(answer.outcome(), want, "{name}");
        syncs.push(json!({ "name": name, "rule": rule, "request": hx(&body), "answer": answer_json(&answer) }));
    };
    let (t, _) = transcript(8, third.xid, head, &third.device);
    let (_, other_sig) = transcript(8, third.xid, head, &[0x4d; 32]);
    fixed("signature-by-another-key", "step 4", [8; 16], t, other_sig, "not-synced").await;
    let approval: Json = serde_json::from_str(
        &std::fs::read_to_string(
            vector_path()
                .expect("the protocol checkout")
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("browser-approval-v1/browser-approval-v1.json"),
        )
        .expect("the browser approval vectors"),
    )
    .unwrap();
    let case = &approval["cases"][0];
    assert_eq!((case["name"].as_str(), case["expect"].as_str()), (Some("first-party-ed25519"), Some("ok")));
    let unhex = |v: &Json| -> Vec<u8> {
        let text = v.as_str().unwrap();
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    };
    let vector_transcript = unhex(&case["transcript"]);
    let vector_tkt = ApprovalTranscript::from_bytes(&vector_transcript).unwrap().ticket_id;
    fixed(
        "browser-approval-vector-first-party-ed25519",
        "step 5: the signature verifies, and the transcript's XID and authority state are not the chain's",
        vector_tkt,
        vector_transcript,
        unhex(&case["sig"]["sig"]),
        "not-synced",
    )
    .await;
    drop(fixed);

    let (outcomes_rival, _) = replay(&m.prefix.iter().chain([&m.a, &m.b, &m.c]).collect::<Vec<_>>());
    json!({
        "standard": "identikey-native-history-service-v1",
        "generated_by": "identikey-core crates/identikey-server/src/native_history_vectors.rs",
        "encoding": "Every byte string is lower-case hex. Requests and answers are whole HTTP bodies. All signatures are Ed25519, which is deterministic, so the file is reproducible from the seeds.",
        "identity": {
            "control_seed": hx(&id.control),
            "device_seed": hx(&id.device),
            "device_key": hx(&public(&id.device)),
            "xid": hx(&id.xid),
            "xid_base58": Xid::from_bytes(id.xid).to_string(),
            "hosts": [BASE_A, BASE_B, BASE_C],
            "document": hx(&id.doc),
            "moved_document": hx(&m.moved_doc),
            "moved_hosts": [BASE_B, BASE_C, "https://host-d.native-history.test"],
        },
        "host": { "base": BASE_A, "service_description": hx(&call(app, "GET", "/native-history/v1", Vec::new()).await.body) },
        "declared_uris": uris(),
        "bundles": {
            "genesis-with-document": { "bytes": hx(&bundle(id, &id.chain[..1], &[], Some(&id.doc)).to_bytes()), "status": "active" },
            "four-records": { "bytes": hx(&served_prefix.body), "status": "active", "note": "as the host served it after the seed" },
            "head-changes-the-document": { "bytes": hx(&changed.body), "status": "active", "note": "record 5 commits to moved_document, which no longer names host A; the host keeps serving" },
            "rivals-in-other": { "bytes": hx(&with_rival.body), "status": "conflict",
                "replay": outcomes_rival, "note": "as the host served it after the conflict and retained rows" },
        },
        "publish": { "note": "POST {base}/native-history/v1/{xid}/records, in this order, against a host seeded with four-records.", "rows": publish },
        "not_served": {
            "note": "The same five POST bodies get this one answer, byte for byte, from a host that has never seen the XID, a host that holds its chain with no marker, a host where the XID is hosted, and a host with no base. GET is 404 with an empty body in all four.",
            "requests": not_served,
            "answer": one_answer,
            "get": answer_json(&get_404),
        },
        "seeds": { "note": "PUT {base}/native-history/v1/{xid} on host A, in this order.", "rows": seeds },
        "issuer_sync": {
            "note": "POST {issuer}/native-history/v1/issuer-sync with Authorization: Bearer <base64url of app_secret>. A live ticket holds random bytes, so steps 2 and 3 (the ticket and what it issued) are taken as passed for a ticket with this secret; the host's tests run them against real tickets, and their refusals are byte-equal to the not-synced answer here. Step 4 is real: each signature is verified by the approval standard's rule. Rows run in order against one provider that starts empty.",
            "app_secret": hx(&[0x5e; 32]),
            "xid": hx(&third.xid),
            "rows": syncs,
        },
        "order": order(&m),
        "evidence_sets": evidence_sets(&m),
        "reader": reader(&m),
    })
}

fn vector_path() -> Option<std::path::PathBuf> {
    let root = match std::env::var_os("IDENTIKEY_PROTOCOL") {
        Some(dir) => std::path::PathBuf::from(dir),
        None => std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../identikey-protocol"),
    };
    root.join("docs/standards")
        .is_dir()
        .then(|| root.join("docs/standards/vectors/native-history-service-v1/native-history-service-v1.json"))
}

/// Fails when the protocol checkout is absent, when the file is missing,
/// and when it differs. `NATIVE_HISTORY_VECTORS_WRITE=1` writes the file
/// and then fails too: a run that wrote its own expectations has checked
/// nothing. Run it again without the variable.
#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn the_protocol_vectors_are_what_this_host_produces(pool: PgPool) {
    let generated = serde_json::to_string_pretty(&generate(&pool).await).unwrap() + "\n";
    let path = vector_path().unwrap_or_else(|| {
        panic!(
            "no identikey-protocol checkout beside this one (or under IDENTIKEY_PROTOCOL): \
             the vectors cannot be compared, and that is a failure, not a pass"
        )
    });
    if std::env::var("NATIVE_HISTORY_VECTORS_WRITE").as_deref() == Ok("1") {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &generated).unwrap();
        panic!(
            "wrote {}. This run compared nothing: review the diff and run again without \
             NATIVE_HISTORY_VECTORS_WRITE",
            path.display()
        );
    }
    let on_disk = std::fs::read_to_string(&path).unwrap_or_else(|_| {
        panic!("{} is missing: run with NATIVE_HISTORY_VECTORS_WRITE=1", path.display())
    });
    assert!(
        on_disk == generated,
        "the vectors differ from what the host produces: run with NATIVE_HISTORY_VECTORS_WRITE=1 and review the diff"
    );
}
