//! One test for each scenario of the managed group approval delta
//! (openspec managed-custody, change `add-managed-group-approval`), under
//! its name. Real Postgres, software passkeys. Every fixture chain is
//! checked by the verifier before it is used.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bc_components::PrivateKeyBase;
use identikey_group::{
    By, Checked, FoundBody, GrantBody, Key, Member, Policy, Reason, RosterBody, Rule, Rules, State,
    Threshold,
    build::{self, Content, SignedEntry, Signer},
    check_entry, check_founding, key as group_key,
    verify::{Input, Verdict, verify},
};
use identikey_group_client::{model, wire};
use identikey_keys::{
    BeginGroupApproval, BegunGroupApproval, CustodyRung, GROUP_APPROVAL_TTL, GroupApprovalError,
    GroupApprovalFinish, GroupApprovalProof, GroupApprovalRole, KeysStore, ManagedKeyring,
    OperationalEd25519, RetrievedGroupApproval, Xid, c2_native, operational_ed25519_public,
    verifier_commitment,
};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use webauthn_authenticator_rs::{prelude::WebauthnAuthenticator, softpasskey::SoftPasskey};
use webauthn_rs::prelude::{
    CreationChallengeResponse, PublicKeyCredential, RequestChallengeResponse,
};

use super::{GroupApproval, flag_from_env, with_group_approval};
use crate::ceremonies::CeremonyHub;
use crate::webauthn::WebAuthnConfig;

const VERIFIER: &str = "the-caller-keeps-this";
const D1: [u8; 32] = [0xd1; 32];
const D2: [u8; 32] = [0xd2; 32];

fn origin() -> url::Url {
    url::Url::parse("https://auth.identikey.me").unwrap()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A hosted account at C2 with a known operational key and one passkey.
struct Account {
    xid: Xid,
    key: Signer,
    passkey: WebauthnAuthenticator<SoftPasskey>,
}

impl Account {
    fn member_xid(&self) -> [u8; 32] {
        *self.xid.as_bytes()
    }
}

struct World {
    pool: PgPool,
    store: KeysStore,
    hub: Arc<CeremonyHub>,
    keyring: Arc<ManagedKeyring>,
    now: u64,
    a: Account,
    kb: Signer,
    b_xid: [u8; 32],
    witness: Signer,
    exit: Signer,
    /// Group G, its founding entry, the state after it, and its log.
    group: [u8; 32],
    e0_hash: [u8; 32],
    state0: State,
    log: Vec<u8>,
}

fn owner(xid: [u8; 32], keys: Vec<Key>) -> Member {
    model::member(xid, keys, vec!["owner".into()])
}

fn rules(k: u64) -> Rules {
    let rule = || Rule::new(Threshold::Number(k), "owner");
    Rules {
        roster: rule(),
        policy: rule(),
        delegate: Some(rule()),
        revoke: Some(rule()),
    }
}

/// A founding entry for this roster, with every rule `k of owner`.
fn founding(
    mut roster: Vec<Member>,
    k: u64,
    witness: &Signer,
    exit: &Signer,
    actor: [u8; 32],
) -> (Content, State) {
    roster.sort_by_key(|m| m.xid);
    let policy = Policy::v1(rules(k), witness.key(), Some(exit.key()));
    let state = model::found_state(&roster, &policy);
    let body = FoundBody {
        v: 1,
        salt: [7; 16],
        roster,
        policy,
        state: state.digest(),
    };
    (build::found(&body, actor, (1, 0)), state)
}

/// A group founded by `signers`, settled by the witness, as a verified log.
fn found_group(
    roster: Vec<Member>,
    k: u64,
    witness: &Signer,
    exit: &Signer,
    actor: &Signer,
    signers: &[&Signer],
    now: u64,
) -> ([u8; 32], [u8; 32], State, Vec<u8>) {
    let (content, state) = founding(roster, k, witness, exit, actor.public());
    let group = content.xid();
    let entry = SignedEntry::new(content).sign_all(signers.iter().copied());
    check_founding(&group, &entry.to_bytes(), &entry.keys()).expect("the founding entry is valid");
    let settled = build::settled(&entry, witness, By::Witness, &group, 0, now - 10);
    let log = build::bundle(vec![settled], Vec::new(), None);
    let outcome = verify(&Input {
        xid: group,
        bundle: &log,
        stored: None,
        now,
        nonce: None,
        grant: None,
        cap: None,
    });
    assert!(
        matches!(outcome.verdict, Verdict::Accept(_)),
        "the fixture log verifies"
    );
    (group, entry.content.entry_hash(), state, log)
}

async fn account(
    store: &KeysStore,
    hub: &CeremonyHub,
    keyring: &ManagedKeyring,
    with_passkey: bool,
) -> Account {
    let operational = OperationalEd25519::generate();
    let document = c2_native(&PrivateKeyBase::new(), operational.public_keys()).unwrap();
    let xid = Xid::from(bc_components::XIDProvider::xid(&document));
    let public = operational_ed25519_public(&document).unwrap();
    let blob = keyring.seal(xid, &public, operational.seed()).unwrap();
    store
        .create_managed(CustodyRung::C2, &document, &blob)
        .await
        .unwrap();
    let mut passkey = WebauthnAuthenticator::new(SoftPasskey::new(true));
    if with_passkey {
        let (session, mut options) = hub.begin_register(store, xid).await.unwrap();
        options["authenticatorSelection"]["residentKey"] = "discouraged".into();
        options["authenticatorSelection"]["requireResidentKey"] = false.into();
        let credential = passkey
            .do_registration(
                origin(),
                CreationChallengeResponse {
                    public_key: serde_json::from_value(options).unwrap(),
                },
            )
            .unwrap();
        hub.finish_register(store, &session, xid, credential, None)
            .await
            .unwrap();
    }
    let key = Signer::from_seed(operational.seed());
    assert_eq!(key.public(), public);
    Account { xid, key, passkey }
}

async fn world(pool: PgPool) -> World {
    let store = KeysStore::from_pool(pool.clone());
    let hub = Arc::new(
        CeremonyHub::new(&WebAuthnConfig {
            rp_id: "auth.identikey.me".into(),
            expected_origins: vec!["https://auth.identikey.me".into()],
        })
        .unwrap(),
    );
    let keyring = Arc::new(ManagedKeyring::single("test", [0x6d; 32]));
    let now = unix_now();
    let a = account(&store, &hub, &keyring, true).await;
    let kb = Signer::from_seed(&[0xb0; 32]);
    let b_xid = [0xb1; 32];
    let witness = Signer::from_seed(&[0xa7; 32]);
    let exit = Signer::from_seed(&[0xe7; 32]);
    let (group, e0_hash, state0, log) = found_group(
        vec![
            owner(a.member_xid(), vec![a.key.key()]),
            owner(b_xid, vec![kb.key()]),
        ],
        2,
        &witness,
        &exit,
        &kb,
        &[&a.key, &kb],
        now,
    );
    World {
        pool,
        store,
        hub,
        keyring,
        now,
        a,
        kb,
        b_xid,
        witness,
        exit,
        group,
        e0_hash,
        state0,
        log,
    }
}

impl World {
    /// E1 (grant D1) or E1' (grant D2): a delegate entry after E0.
    fn delegate(&self, grant: [u8; 32], actor: &Signer, exp: u64) -> Content {
        let body = GrantBody {
            group: self.group,
            seq: 1,
            exp,
            grant,
            state: model::grant_state(&self.state0, grant, true).digest(),
        };
        build::delegate(&body, actor.public(), self.e0_hash, (2, 0))
    }

    fn e1(&self) -> Content {
        self.delegate(D1, &self.kb, self.now + 3600)
    }

    /// E1 signed by Kb alone: open, because `2 of owner` is not met.
    fn e1_by_kb(&self) -> Vec<u8> {
        let signed = SignedEntry::new(self.e1()).sign(&self.kb);
        assert_eq!(
            self.check(&signed.to_bytes(), &signed.keys()).unwrap_err(),
            Reason::RuleNotMet
        );
        proposal(&signed)
    }

    fn check(&self, op: &[u8], keys: &[Key]) -> Result<Checked, Reason> {
        check_entry(&self.group, &self.state0, &self.e0_hash, op, keys).map_err(|r| r.reason)
    }

    fn state(&self, dev_login: bool) -> GroupApproval {
        GroupApproval {
            store: self.store.clone(),
            ceremonies: Arc::clone(&self.hub),
            managed_keys: Arc::clone(&self.keyring),
            dev_login,
        }
    }

    fn app(&self, dev_login: bool) -> Router {
        with_group_approval(Router::new(), Some(self.state(dev_login)))
    }

    async fn begin_with(
        &self,
        xid: Xid,
        group: [u8; 32],
        form: Form<'_>,
        bundle: Option<&[u8]>,
        proof: GroupApprovalProof,
        dev_enabled: bool,
        now: u64,
    ) -> Result<BegunGroupApproval, GroupApprovalError> {
        let (proposal, entry) = match form {
            Form::Proposal(bytes) => (Some(bytes), None),
            Form::Entry(bytes) => (None, Some(bytes)),
        };
        let request = BeginGroupApproval {
            xid,
            group,
            proposal,
            entry,
            bundle,
            verifier_commitment: verifier_commitment(VERIFIER),
            proof,
            dev_enabled,
            now,
        };
        if proof == GroupApprovalProof::A3 {
            let passkeys = self
                .hub
                .group_assert_passkeys(&self.store, xid)
                .await
                .unwrap();
            let hub = Arc::clone(&self.hub);
            let start = move |digest: &[u8; 32]| {
                hub.start_group_assert(&passkeys, digest)
                    .map_err(|e| e.to_string())
            };
            self.store.begin_group_approval(request, Some(&start)).await
        } else {
            self.store.begin_group_approval(request, None).await
        }
    }

    /// Begin for A in G with G's log and proof `a3`.
    async fn begin(&self, form: Form<'_>) -> Result<BegunGroupApproval, GroupApprovalError> {
        self.begin_with(
            self.a.xid,
            self.group,
            form,
            Some(&self.log),
            GroupApprovalProof::A3,
            false,
            self.now,
        )
        .await
    }

    async fn finish_a3(
        &self,
        request_id: Uuid,
        credential: &PublicKeyCredential,
        now: u64,
    ) -> Result<(), GroupApprovalError> {
        self.store
            .finish_group_approval(
                &self.keyring,
                request_id,
                GroupApprovalFinish::A3 {
                    webauthn: self.hub.verifier(),
                    credential,
                },
                now,
            )
            .await
    }

    async fn finish_dev(&self, request_id: Uuid, digest: &[u8]) -> Result<(), GroupApprovalError> {
        self.store
            .finish_group_approval(
                &self.keyring,
                request_id,
                GroupApprovalFinish::Dev {
                    consent_digest: digest,
                },
                self.now,
            )
            .await
    }

    async fn retrieve(&self, request_id: Uuid) -> RetrievedGroupApproval {
        self.store
            .retrieve_group_approval(request_id, VERIFIER, self.now)
            .await
            .unwrap()
    }

    async fn rows(&self) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM group_approval_attempts")
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    /// No state and no signature: the attempt is as begin left it.
    async fn untouched(&self, request_id: Uuid) -> bool {
        sqlx::query_scalar(
            "SELECT state IS NULL AND signature IS NULL FROM group_approval_attempts
             WHERE request_id = $1",
        )
        .bind(request_id)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    async fn consent_rows(&self, xid: Xid, result: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM consent_log
             WHERE xid = $1 AND action = 'group_approval' AND result = $2",
        )
        .bind(xid.as_bytes().as_slice())
        .bind(result)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    async fn custody_events(&self, xid: Xid, ceremony: &str) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM custody_events WHERE xid = $1 AND ceremony = $2")
            .bind(xid.as_bytes().as_slice())
            .bind(ceremony)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }
}

enum Form<'a> {
    Proposal(&'a [u8]),
    Entry(&'a [u8]),
}

fn proposal(signed: &SignedEntry) -> Vec<u8> {
    wire::Proposal {
        op: signed.to_bytes(),
        keys: signed.keys(),
    }
    .to_bytes()
}

/// A WebAuthn assertion by this passkey over the options begin returned.
fn assertion(
    passkey: &mut WebauthnAuthenticator<SoftPasskey>,
    begun: &BegunGroupApproval,
) -> PublicKeyCredential {
    passkey
        .do_authentication(
            origin(),
            RequestChallengeResponse {
                public_key: serde_json::from_value(begun.options.clone().unwrap()).unwrap(),
                mediation: None,
            },
        )
        .unwrap()
}

fn name<T: std::fmt::Debug>(
    result: Result<T, GroupApprovalError>,
) -> (&'static str, Option<String>) {
    let error = result.expect_err("the request is refused");
    (error.name, error.reason)
}

fn refused<T: std::fmt::Debug>(result: Result<T, GroupApprovalError>, expected: &str) {
    assert_eq!(name(result).0, expected);
}

async fn send(
    app: &Router,
    method: &str,
    path: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, Vec<u8>) {
    let mut request = Request::builder().method(method).uri(path);
    let body = match body {
        Some(json) => {
            request = request.header(header::CONTENT_TYPE, "application/json");
            Body::from(json.to_string())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, bytes.to_vec())
}

fn json(bytes: &[u8]) -> serde_json::Value {
    serde_json::from_slice(bytes).unwrap()
}

fn begin_body(world: &World, proposal: &[u8], proof: &str) -> serde_json::Value {
    serde_json::json!({
        "xid": world.a.xid.to_string(),
        "group": Xid::from_bytes(world.group).to_string(),
        "proposal": URL_SAFE_NO_PAD.encode(proposal),
        "bundle": URL_SAFE_NO_PAD.encode(&world.log),
        "verifier_commitment": URL_SAFE_NO_PAD.encode(verifier_commitment(VERIFIER)),
        "proof": proof,
    })
}

// ---------------------------------------------------------------------------
// Requirement: Managed group approval is off unless enabled
// ---------------------------------------------------------------------------

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn off_by_default(pool: PgPool) {
    let world = world(pool).await;
    let off = with_group_approval(Router::new(), None);
    let body = begin_body(&world, &world.e1_by_kb(), "a3");
    let (status, _) = send(&off, "POST", "/group-approval/begin", Some(body)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    for path in [
        "/group-approval",
        "/group-approval/",
        "/group-approval/retrieve",
        "/group-approval/finish/a3",
        "/group-approval/finish/dev",
        "/group-approval/key/x",
    ] {
        for method in ["GET", "POST"] {
            let (status, _) = send(&off, method, path, None).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
        }
    }
    assert_eq!(world.rows().await, 0);
}

#[test]
fn flag_with_another_value() {
    assert!(!flag_from_env(None).unwrap());
    assert!(!flag_from_env(Some("")).unwrap());
    assert!(flag_from_env(Some("1")).unwrap());
    for other in ["true", "0", "yes", "11", "on"] {
        assert!(flag_from_env(Some(other)).is_err(), "{other}");
    }
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn key_of_a_managed_account(pool: PgPool) {
    let world = world(pool).await;
    let path = format!("/group-approval/key/{}", world.a.xid);
    let (status, body) = send(&world.app(false), "GET", &path, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        json(&body)["key"],
        Xid::from_bytes(world.a.key.public()).to_string()
    );
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn key_of_an_unknown_account(pool: PgPool) {
    let world = world(pool).await;
    let path = format!("/group-approval/key/{}", Xid::from_bytes([0x99; 32]));
    let (status, _) = send(&world.app(false), "GET", &path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------
// Requirement: The OP signs a group entry only as the entry it read
// ---------------------------------------------------------------------------

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn begin_for_an_approver(pool: PgPool) {
    let world = world(pool).await;
    let e1 = world.e1();
    let body = begin_body(&world, &world.e1_by_kb(), "a3");
    let (status, answer) = send(
        &world.app(false),
        "POST",
        "/group-approval/begin",
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let answer = json(&answer);
    assert_eq!(answer["role"], "approver");
    assert_eq!(
        answer["key"],
        Xid::from_bytes(world.a.key.public()).to_string()
    );
    assert_eq!(
        answer["entry"],
        Xid::from_bytes(e1.entry_hash()).to_string()
    );
    assert_eq!(
        answer["sign_digest"],
        URL_SAFE_NO_PAD.encode(e1.sign_digest())
    );
    // The request options carry the consent digest as their challenge.
    assert_eq!(answer["options"]["challenge"], answer["consent_digest"]);
    let (proof, open): (String, bool) =
        sqlx::query_as("SELECT proof, state IS NULL FROM group_approval_attempts WHERE xid = $1")
            .bind(world.a.xid.as_bytes().as_slice())
            .fetch_one(&world.pool)
            .await
            .unwrap();
    assert_eq!((proof.as_str(), open), ("a3", true));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn a_digest_is_not_an_entry(pool: PgPool) {
    let world = world(pool).await;
    let digest = world.e1().sign_digest();
    refused(world.begin(Form::Entry(&digest)).await, "entry-rejected");
    assert_eq!(world.rows().await, 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn unknown_member_in_the_request(pool: PgPool) {
    let world = world(pool).await;
    let mut body = begin_body(&world, &world.e1_by_kb(), "a3");
    body["digest"] = URL_SAFE_NO_PAD.encode([0x55; 32]).into();
    let (status, answer) = send(
        &world.app(false),
        "POST",
        "/group-approval/begin",
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json(&answer)["error"], "malformed");
    assert_eq!(world.rows().await, 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn unreadable_kind(pool: PgPool) {
    let world = world(pool).await;
    let mut content = world.e1();
    content.kind = "group.future".into();
    let signed = SignedEntry::new(content).sign(&world.kb);
    refused(
        world.begin(Form::Proposal(&proposal(&signed))).await,
        "entry-unreadable",
    );
    assert_eq!(world.rows().await, 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn chain_that_does_not_verify(pool: PgPool) {
    let world = world(pool).await;
    // G's log with E0's receipt made by a key that is not W.
    let (content, _) = founding(
        vec![
            owner(world.a.member_xid(), vec![world.a.key.key()]),
            owner(world.b_xid, vec![world.kb.key()]),
        ],
        2,
        &world.witness,
        &world.exit,
        world.kb.public(),
    );
    let e0 = SignedEntry::new(content).sign_all([&world.a.key, &world.kb]);
    let stranger = Signer::from_seed(&[0x66; 32]);
    let bad = build::bundle(
        vec![build::settled(
            &e0,
            &stranger,
            By::Witness,
            &world.group,
            0,
            world.now - 10,
        )],
        Vec::new(),
        None,
    );
    let result = world
        .begin_with(
            world.a.xid,
            world.group,
            Form::Proposal(&world.e1_by_kb()),
            Some(&bad),
            GroupApprovalProof::A3,
            false,
            world.now,
        )
        .await;
    refused(result, "chain-rejected");
    assert_eq!(world.rows().await, 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn entry_that_does_not_follow_the_supplied_chain(pool: PgPool) {
    let world = world(pool).await;
    let state1 = model::grant_state(&world.state0, D1, true);
    let body = GrantBody {
        group: world.group,
        seq: 2,
        exp: world.now + 3600,
        grant: D2,
        state: model::grant_state(&state1, D2, true).digest(),
    };
    let e2 = build::delegate(&body, world.kb.public(), world.e1().entry_hash(), (3, 0));
    let signed = SignedEntry::new(e2).sign(&world.kb);
    refused(
        world.begin(Form::Proposal(&proposal(&signed))).await,
        "parent-not-chain-end",
    );
    assert_eq!(world.rows().await, 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn stated_result_is_not_the_computed_one(pool: PgPool) {
    let world = world(pool).await;
    let body = GrantBody {
        group: world.group,
        seq: 1,
        exp: world.now + 3600,
        grant: D1,
        state: [0; 32],
    };
    let content = build::delegate(&body, world.kb.public(), world.e0_hash, (2, 0));
    let signed = SignedEntry::new(content).sign(&world.kb);
    refused(
        world.begin(Form::Proposal(&proposal(&signed))).await,
        "state-mismatch",
    );
    assert_eq!(world.rows().await, 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn expired_entry(pool: PgPool) {
    let world = world(pool).await;
    let signed = SignedEntry::new(world.delegate(D1, &world.kb, world.now - 1)).sign(&world.kb);
    refused(
        world.begin(Form::Proposal(&proposal(&signed))).await,
        "expired",
    );
    assert_eq!(world.rows().await, 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn key_that_has_no_seat(pool: PgPool) {
    let world = world(pool).await;
    let c = account(&world.store, &world.hub, &world.keyring, true).await;
    let result = world
        .begin_with(
            c.xid,
            world.group,
            Form::Proposal(&world.e1_by_kb()),
            Some(&world.log),
            GroupApprovalProof::A3,
            false,
            world.now,
        )
        .await;
    refused(result, "key-not-candidate");
    assert_eq!(world.rows().await, 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn seat_under_another_name(pool: PgPool) {
    let world = world(pool).await;
    // Group H: Ka sits under a member XID that is not A's account XID.
    let (h, h0, h_state, h_log) = found_group(
        vec![
            owner([0xee; 32], vec![world.a.key.key()]),
            owner(world.b_xid, vec![world.kb.key()]),
        ],
        2,
        &world.witness,
        &world.exit,
        &world.kb,
        &[&world.a.key, &world.kb],
        world.now,
    );
    let body = GrantBody {
        group: h,
        seq: 1,
        exp: world.now + 3600,
        grant: D1,
        state: model::grant_state(&h_state, D1, true).digest(),
    };
    let signed =
        SignedEntry::new(build::delegate(&body, world.kb.public(), h0, (2, 0))).sign(&world.kb);
    let result = world
        .begin_with(
            world.a.xid,
            h,
            Form::Proposal(&proposal(&signed)),
            Some(&h_log),
            GroupApprovalProof::A3,
            false,
            world.now,
        )
        .await;
    refused(result, "seat-not-account");
    assert_eq!(world.rows().await, 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn schnorr_era_account(pool: PgPool) {
    let world = world(pool).await;
    // The default keys of a `PrivateKeyBase` are Schnorr.
    let document = c2_native(&PrivateKeyBase::new(), &PrivateKeyBase::new()).unwrap();
    let s = world
        .store
        .create_managed(CustodyRung::C2, &document, &[0x51, 0x47])
        .await
        .unwrap();
    let result = world
        .begin_with(
            s,
            world.group,
            Form::Proposal(&world.e1_by_kb()),
            Some(&world.log),
            GroupApprovalProof::A3,
            false,
            world.now,
        )
        .await;
    refused(result, "account-not-managed");
    assert_eq!(world.rows().await, 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn entry_refused_for_another_reason(pool: PgPool) {
    let world = world(pool).await;
    // E1 carrying, under Kb, a signature Kb did not make.
    let stranger = Signer::from_seed(&[0x66; 32]);
    let e1 = world.e1();
    let forged = SignedEntry::new(e1.clone())
        .with_signature(stranger.sign(&e1.sign_digest()), world.kb.key());
    let result = world.begin(Form::Proposal(&proposal(&forged))).await;
    assert_eq!(
        name(result),
        ("entry-rejected", Some("signature-invalid".to_string()))
    );
    assert_eq!(world.rows().await, 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn too_many_attempts(pool: PgPool) {
    let world = world(pool).await;
    let e1 = world.e1_by_kb();
    for _ in 0..8 {
        world.begin(Form::Proposal(&e1)).await.unwrap();
    }
    refused(world.begin(Form::Proposal(&e1)).await, "too-many-attempts");
    assert_eq!(world.rows().await, 8);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn expired_attempts_do_not_hold_a_place(pool: PgPool) {
    let world = world(pool).await;
    let e1 = world.e1_by_kb();
    for _ in 0..8 {
        world.begin(Form::Proposal(&e1)).await.unwrap();
    }
    // Later than every attempt's `exp`, and before the entry's.
    let later = world.now + GROUP_APPROVAL_TTL + 1;
    world
        .begin_with(
            world.a.xid,
            world.group,
            Form::Proposal(&e1),
            Some(&world.log),
            GroupApprovalProof::A3,
            false,
            later,
        )
        .await
        .unwrap();
    assert_eq!(world.rows().await, 9);
    let kept: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM group_approval_attempts WHERE bundle IS NOT NULL AND exp <= $1",
    )
    .bind(i64::try_from(later).unwrap())
    .fetch_one(&world.pool)
    .await
    .unwrap();
    assert_eq!(kept, 8);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn attempt_cannot_be_rebound(pool: PgPool) {
    let mut world = world(pool).await;
    let c = account(&world.store, &world.hub, &world.keyring, false).await;
    let begun = world
        .begin(Form::Proposal(&world.e1_by_kb()))
        .await
        .unwrap();
    for (column, value) in [
        ("sign_digest", vec![0x55_u8; 32]),
        ("signing_key", vec![0x55; 32]),
        ("xid", c.xid.as_bytes().to_vec()),
        ("entry_hash", vec![0x55; 32]),
        ("nonce", vec![0x55; 32]),
        ("consent_digest", vec![0x55; 32]),
        ("verifier_commitment", vec![0x55; 32]),
    ] {
        // Even as part of the update that ends the attempt.
        let statement = format!(
            "UPDATE group_approval_attempts
             SET {column} = $2, state = 'failed', reason = 'x', ended_at = 1,
                 bundle = NULL, webauthn_state = NULL
             WHERE request_id = $1"
        );
        let result = sqlx::query(sqlx::AssertSqlSafe(statement))
            .bind(begun.request_id)
            .bind(value)
            .execute(&world.pool)
            .await;
        assert!(result.is_err(), "{column} cannot change");
    }
    let proof = sqlx::query(
        "UPDATE group_approval_attempts
         SET proof = 'dev', state = 'failed', reason = 'x', ended_at = 1,
             bundle = NULL, webauthn_state = NULL, webauthn_options = NULL
         WHERE request_id = $1",
    )
    .bind(begun.request_id)
    .execute(&world.pool)
    .await;
    assert!(proof.is_err(), "proof cannot change");
    // An update that does not end the attempt is refused too.
    let idle =
        sqlx::query("UPDATE group_approval_attempts SET bundle = NULL WHERE request_id = $1")
            .bind(begun.request_id)
            .execute(&world.pool)
            .await;
    assert!(idle.is_err());
    assert!(world.untouched(begun.request_id).await);
    // And an attempt that has ended is never changed.
    let credential = assertion(&mut world.a.passkey, &begun);
    world
        .finish_a3(begun.request_id, &credential, world.now)
        .await
        .unwrap();
    let again =
        sqlx::query("UPDATE group_approval_attempts SET reason = NULL WHERE request_id = $1")
            .bind(begun.request_id)
            .execute(&world.pool)
            .await;
    assert!(again.is_err());
    assert!(
        sqlx::query("TRUNCATE group_approval_attempts")
            .execute(&world.pool)
            .await
            .is_err()
    );
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn proposer_with_no_signature_yet(pool: PgPool) {
    let world = world(pool).await;
    let e1p = world.delegate(D1, &world.a.key, world.now + 3600);
    let begun = world.begin(Form::Entry(&e1p.entry_bytes())).await.unwrap();
    assert_eq!(begun.role, GroupApprovalRole::Proposer);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn proposer_after_another_owner_signed(pool: PgPool) {
    let world = world(pool).await;
    let e1p = world.delegate(D1, &world.a.key, world.now + 3600);
    let signed = SignedEntry::new(e1p).sign(&world.kb);
    assert_eq!(
        world.check(&signed.to_bytes(), &signed.keys()).unwrap_err(),
        Reason::ActorNotSigner
    );
    let begun = world
        .begin(Form::Proposal(&proposal(&signed)))
        .await
        .unwrap();
    assert_eq!(begun.role, GroupApprovalRole::Proposer);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn bare_entry_proposed_by_someone_else(pool: PgPool) {
    let world = world(pool).await;
    refused(
        world.begin(Form::Entry(&world.e1().entry_bytes())).await,
        "actor-not-key",
    );
    assert_eq!(world.rows().await, 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn bare_entry_proposed_by_a_key_the_entry_adds(pool: PgPool) {
    let world = world(pool).await;
    let c = account(&world.store, &world.hub, &world.keyring, true).await;
    let set = vec![owner(c.member_xid(), vec![c.key.key()])];
    let body = RosterBody {
        group: world.group,
        seq: 1,
        exp: world.now + 3600,
        state: model::roster_state(&world.state0, &set, &[]).digest(),
        set: Some(set),
        drop: None,
    };
    let rc = build::roster(&body, c.key.public(), world.e0_hash, (2, 0));
    let result = world
        .begin_with(
            c.xid,
            world.group,
            Form::Entry(&rc.entry_bytes()),
            Some(&world.log),
            GroupApprovalProof::A3,
            false,
            world.now,
        )
        .await;
    refused(result, "actor-not-member");
    assert_eq!(world.rows().await, 0);
}

/// F0: a founding entry whose one owner is A, every rule `1 of owner`.
fn sole_founding(world: &World, keys: Vec<Key>) -> Content {
    founding(
        vec![owner(world.a.member_xid(), keys)],
        1,
        &world.witness,
        &world.exit,
        world.a.key.public(),
    )
    .0
}

async fn begin_founding(
    world: &World,
    content: &Content,
    bundle: Option<&[u8]>,
) -> Result<BegunGroupApproval, GroupApprovalError> {
    world
        .begin_with(
            world.a.xid,
            content.xid(),
            Form::Entry(&content.entry_bytes()),
            bundle,
            GroupApprovalProof::A3,
            false,
            world.now,
        )
        .await
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn bare_founding_entry_over_a_limit(pool: PgPool) {
    let world = world(pool).await;
    let mut keys = vec![world.a.key.key()];
    keys.extend((1..=8_u8).map(|i| Signer::from_seed(&[i; 32]).key()));
    let f9k = sole_founding(&world, keys);
    assert_eq!(
        name(begin_founding(&world, &f9k, None).await),
        ("entry-rejected", Some("limit-member-keys".to_string()))
    );
    assert_eq!(world.rows().await, 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn founding_entry_of_a_sole_managed_owner(pool: PgPool) {
    let world = world(pool).await;
    let f0 = sole_founding(&world, vec![world.a.key.key()]);
    let begun = begin_founding(&world, &f0, None).await.unwrap();
    assert_eq!(begun.role, GroupApprovalRole::Proposer);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn founding_entry_with_a_bundle(pool: PgPool) {
    let world = world(pool).await;
    let f0 = sole_founding(&world, vec![world.a.key.key()]);
    refused(
        begin_founding(&world, &f0, Some(&world.log)).await,
        "bundle-unexpected",
    );
    assert_eq!(world.rows().await, 0);
}

// ---------------------------------------------------------------------------
// Requirement: The person is shown the entry before consent
// ---------------------------------------------------------------------------

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn page_for_a_delegate_entry(pool: PgPool) {
    let world = world(pool).await;
    let begun = world
        .begin(Form::Proposal(&world.e1_by_kb()))
        .await
        .unwrap();
    let path = format!("/group-approval/{}", begun.request_id);
    let request = Request::builder().uri(&path).body(Body::empty()).unwrap();
    let response = world.app(false).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(response.headers()[header::X_FRAME_OPTIONS], "DENY");
    let csp = response.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .to_string();
    assert!(csp.contains("frame-ancestors 'none'") && csp.contains("script-src 'sha256-"));
    let html = String::from_utf8(
        axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    for shown in [
        Xid::from_bytes(world.group).to_string(),
        Xid::from_bytes(world.e1().entry_hash()).to_string(),
        "group.delegate".to_string(),
        "<dd id=\"seq\">1</dd>".to_string(),
        Xid::from_bytes(D1).to_string(),
        Xid::from_bytes(world.a.key.public()).to_string(),
        "approver".to_string(),
        "IdentiKey has not checked that this is the group".to_string(),
        "cannot be withdrawn".to_string(),
        "IdentiKey holds this key".to_string(),
        "Approve with passkey".to_string(),
    ] {
        assert!(html.contains(&shown), "the page shows {shown}");
    }
    assert!(!html.contains("will settle") && !html.contains("will be approved"));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn page_for_an_ended_attempt(pool: PgPool) {
    let mut world = world(pool).await;
    let begun = world
        .begin(Form::Proposal(&world.e1_by_kb()))
        .await
        .unwrap();
    let credential = assertion(&mut world.a.passkey, &begun);
    world
        .finish_a3(begun.request_id, &credential, world.now)
        .await
        .unwrap();
    let path = format!("/group-approval/{}", begun.request_id);
    let (status, html) = send(&world.app(false), "GET", &path, None).await;
    assert_eq!(status, StatusCode::OK);
    let html = String::from_utf8(html).unwrap();
    assert!(html.contains("was signed with your key"));
    assert!(!html.contains("id=\"go\"") && !html.contains("id=\"approval\""));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn unknown_request(pool: PgPool) {
    let world = world(pool).await;
    let path = format!("/group-approval/{}", Uuid::new_v4());
    let (status, _) = send(&world.app(false), "GET", &path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------
// Requirement: Fresh consent bound to one entry gates the managed signature
// ---------------------------------------------------------------------------

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn approver_signs_after_a_bound_assertion(pool: PgPool) {
    let mut world = world(pool).await;
    let begun = world
        .begin(Form::Proposal(&world.e1_by_kb()))
        .await
        .unwrap();
    assert!(world.retrieve(begun.request_id).await == RetrievedGroupApproval::Pending);
    let credential = assertion(&mut world.a.passkey, &begun);
    world
        .finish_a3(begun.request_id, &credential, world.now)
        .await
        .unwrap();
    let RetrievedGroupApproval::Signed {
        key,
        sig,
        signature,
        proposal,
    } = world.retrieve(begun.request_id).await
    else {
        panic!("the attempt is signed");
    };
    assert_eq!(key, world.a.key.public());
    let verifying = group_key::ed25519_key(&key).unwrap();
    assert!(group_key::verify_strict(
        &verifying,
        &world.e1().sign_digest(),
        &sig
    ));
    let one = wire::Signature::from_bytes(&signature).unwrap();
    assert_eq!((one.key, one.sig), (world.a.key.key(), sig));
    let merged = wire::Proposal::from_bytes(&proposal).unwrap();
    assert_eq!(merged.keys.len(), 2);
    assert!(merged.keys.contains(&world.a.key.key()) && merged.keys.contains(&world.kb.key()));
    assert!(matches!(
        world.check(&merged.op, &merged.keys),
        Ok(Checked::Applied(_))
    ));
    // The same bytes each time.
    assert!(matches!(
        world.retrieve(begun.request_id).await,
        RetrievedGroupApproval::Signed { proposal: again, .. } if again == proposal
    ));
    let (audience, purpose): (String, String) = sqlx::query_as(
        "SELECT audience, purpose FROM consent_log
         WHERE xid = $1 AND action = 'group_approval' AND result = 'signed'
           AND access_level = 'a3' AND proof_kind = 'webauthn_assertion'",
    )
    .bind(world.a.xid.as_bytes().as_slice())
    .fetch_one(&world.pool)
    .await
    .unwrap();
    assert_eq!(audience, Xid::from_bytes(world.group).to_string());
    assert_eq!(
        purpose,
        Xid::from_bytes(world.e1().entry_hash()).to_string()
    );
    assert_eq!(world.custody_events(world.a.xid, "group_approval").await, 1);
    // The ended attempt keeps neither the chain nor the assertion state.
    let dropped: bool = sqlx::query_scalar(
        "SELECT bundle IS NULL AND webauthn_state IS NULL FROM group_approval_attempts
         WHERE request_id = $1",
    )
    .bind(begun.request_id)
    .fetch_one(&world.pool)
    .await
    .unwrap();
    assert!(dropped);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn assertion_for_another_entry(pool: PgPool) {
    let mut world = world(pool).await;
    let t1 = world
        .begin(Form::Proposal(&world.e1_by_kb()))
        .await
        .unwrap();
    let e1_prime =
        SignedEntry::new(world.delegate(D2, &world.kb, world.now + 3600)).sign(&world.kb);
    let t2 = world
        .begin(Form::Proposal(&proposal(&e1_prime)))
        .await
        .unwrap();
    assert_ne!(t1.consent_digest, t2.consent_digest);
    let for_t2 = assertion(&mut world.a.passkey, &t2);
    refused(
        world.finish_a3(t1.request_id, &for_t2, world.now).await,
        "passkey-refused",
    );
    assert!(world.untouched(t1.request_id).await);
    assert!(world.retrieve(t1.request_id).await == RetrievedGroupApproval::Pending);
    assert_eq!(world.consent_rows(world.a.xid, "signed").await, 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn assertion_for_an_earlier_attempt_at_the_same_entry(pool: PgPool) {
    let mut world = world(pool).await;
    let e1 = world.e1_by_kb();
    let t1 = world.begin(Form::Proposal(&e1)).await.unwrap();
    let t3 = world.begin(Form::Proposal(&e1)).await.unwrap();
    assert_eq!(t1.sign_digest, t3.sign_digest);
    assert_ne!(t1.consent_digest, t3.consent_digest);
    let for_t3 = assertion(&mut world.a.passkey, &t3);
    refused(
        world.finish_a3(t1.request_id, &for_t3, world.now).await,
        "passkey-refused",
    );
    assert!(world.untouched(t1.request_id).await);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn stale_assertion(pool: PgPool) {
    let mut world = world(pool).await;
    let begun = world
        .begin(Form::Proposal(&world.e1_by_kb()))
        .await
        .unwrap();
    let credential = assertion(&mut world.a.passkey, &begun);
    refused(
        world
            .finish_a3(begun.request_id, &credential, begun.exp)
            .await,
        "expired",
    );
    assert!(world.untouched(begun.request_id).await);
    let later = world
        .store
        .retrieve_group_approval(begun.request_id, VERIFIER, begun.exp)
        .await
        .unwrap();
    assert!(later == RetrievedGroupApproval::Expired);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn cookie_alone(pool: PgPool) {
    let world = world(pool).await;
    let begun = world
        .begin(Form::Proposal(&world.e1_by_kb()))
        .await
        .unwrap();
    let app = world.app(true);
    // A cookie value is whatever the hosted account pages would set. No
    // route of the ceremony reads it, so its value cannot matter.
    let cookie = "identikey_account=11111111-2222-3333-4444-555555555555";
    for (path, body) in [
        (
            "/group-approval/finish/a3",
            serde_json::json!({ "request_id": begun.request_id }),
        ),
        (
            "/group-approval/finish/dev",
            serde_json::json!({ "request_id": begun.request_id }),
        ),
        (
            "/group-approval/finish/dev",
            serde_json::json!({
                "request_id": begun.request_id,
                "consent_digest": URL_SAFE_NO_PAD.encode(begun.consent_digest),
            }),
        ),
    ] {
        let request = Request::builder()
            .method("POST")
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, cookie)
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
    }
    assert!(world.untouched(begun.request_id).await);
    let request = Request::builder()
        .method("POST")
        .uri("/group-approval/retrieve")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, cookie)
        .body(Body::from(
            serde_json::json!({ "request_id": begun.request_id, "verifier": VERIFIER }).to_string(),
        ))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(json(&body), serde_json::json!({ "state": "pending" }));
    assert_eq!(world.consent_rows(world.a.xid, "signed").await, 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn assertion_used_twice(pool: PgPool) {
    let mut world = world(pool).await;
    let begun = world
        .begin(Form::Proposal(&world.e1_by_kb()))
        .await
        .unwrap();
    let credential = assertion(&mut world.a.passkey, &begun);
    world
        .finish_a3(begun.request_id, &credential, world.now)
        .await
        .unwrap();
    let first = world.retrieve(begun.request_id).await;
    refused(
        world
            .finish_a3(begun.request_id, &credential, world.now)
            .await,
        "attempt-finished",
    );
    assert!(world.retrieve(begun.request_id).await == first);
    assert_eq!(world.consent_rows(world.a.xid, "signed").await, 1);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn passkey_of_another_account(pool: PgPool) {
    let world = world(pool).await;
    let mut c = account(&world.store, &world.hub, &world.keyring, true).await;
    let begun = world
        .begin(Form::Proposal(&world.e1_by_kb()))
        .await
        .unwrap();
    // C's passkey signs A's challenge: the options name C's credential so
    // that the authenticator will answer.
    let c_passkeys = world
        .hub
        .group_assert_passkeys(&world.store, c.xid)
        .await
        .unwrap();
    let (options, _) = world
        .hub
        .start_group_assert(&c_passkeys, &begun.consent_digest)
        .unwrap();
    let credential = assertion(
        &mut c.passkey,
        &BegunGroupApproval {
            options: Some(options),
            ..begun.clone()
        },
    );
    refused(
        world
            .finish_a3(begun.request_id, &credential, world.now)
            .await,
        "passkey-refused",
    );
    assert!(world.untouched(begun.request_id).await);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn passkey_revoked_before_finish(pool: PgPool) {
    let mut world = world(pool).await;
    let begun = world
        .begin(Form::Proposal(&world.e1_by_kb()))
        .await
        .unwrap();
    let credential = assertion(&mut world.a.passkey, &begun);
    let device: Uuid = sqlx::query_scalar("SELECT id FROM credentials WHERE xid = $1")
        .bind(world.a.xid.as_bytes().as_slice())
        .fetch_one(&world.pool)
        .await
        .unwrap();
    world
        .store
        .revoke_device(world.a.xid, device)
        .await
        .unwrap();
    refused(
        world
            .finish_a3(begun.request_id, &credential, world.now)
            .await,
        "passkey-refused",
    );
    assert!(world.untouched(begun.request_id).await);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn blob_that_does_not_open(pool: PgPool) {
    let mut world = world(pool).await;
    let begun = world
        .begin(Form::Proposal(&world.e1_by_kb()))
        .await
        .unwrap();
    let credential = assertion(&mut world.a.passkey, &begun);
    // The blob of another account, sealed for that account's XID and key.
    let other = OperationalEd25519::generate();
    let other_doc = c2_native(&PrivateKeyBase::new(), other.public_keys()).unwrap();
    let swapped = world
        .keyring
        .seal(
            Xid::from(bc_components::XIDProvider::xid(&other_doc)),
            &operational_ed25519_public(&other_doc).unwrap(),
            other.seed(),
        )
        .unwrap();
    sqlx::query("UPDATE custody_records SET managed_key_blob = $2 WHERE xid = $1")
        .bind(world.a.xid.as_bytes().as_slice())
        .bind(swapped)
        .execute(&world.pool)
        .await
        .unwrap();
    refused(
        world
            .finish_a3(begun.request_id, &credential, world.now)
            .await,
        "key-unavailable",
    );
    assert!(world.untouched(begun.request_id).await);
    assert_eq!(world.consent_rows(world.a.xid, "signed").await, 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn signature_completes_an_entry_the_verifier_refuses(pool: PgPool) {
    let mut world = world(pool).await;
    // R drops the member that holds Kb. One owner is left, and every rule
    // still needs two.
    let body = RosterBody {
        group: world.group,
        seq: 1,
        exp: world.now + 3600,
        set: None,
        drop: Some(vec![world.b_xid]),
        state: model::roster_state(&world.state0, &[], &[world.b_xid]).digest(),
    };
    let r = build::roster(&body, world.kb.public(), world.e0_hash, (2, 0));
    let by_kb = SignedEntry::new(r.clone()).sign(&world.kb);
    assert_eq!(
        world.check(&by_kb.to_bytes(), &by_kb.keys()).unwrap_err(),
        Reason::RuleNotMet
    );
    let by_both = SignedEntry::new(r).sign_all([&world.a.key, &world.kb]);
    assert_eq!(
        world
            .check(&by_both.to_bytes(), &by_both.keys())
            .unwrap_err(),
        Reason::LockoutKAboveHolders
    );
    let begun = world
        .begin(Form::Proposal(&proposal(&by_kb)))
        .await
        .unwrap();
    let credential = assertion(&mut world.a.passkey, &begun);
    assert_eq!(
        name(
            world
                .finish_a3(begun.request_id, &credential, world.now)
                .await
        ),
        (
            "entry-rejected",
            Some("lockout-k-above-holders".to_string())
        )
    );
    assert!(
        world.retrieve(begun.request_id).await
            == RetrievedGroupApproval::Failed {
                reason: "lockout-k-above-holders".into()
            }
    );
    let signature: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT signature FROM group_approval_attempts WHERE request_id = $1")
            .bind(begun.request_id)
            .fetch_one(&world.pool)
            .await
            .unwrap();
    assert!(signature.is_none());
    assert_eq!(world.consent_rows(world.a.xid, "refused").await, 1);
    assert_eq!(world.consent_rows(world.a.xid, "signed").await, 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn proposers_first_signature(pool: PgPool) {
    let mut world = world(pool).await;
    let e1p = world.delegate(D1, &world.a.key, world.now + 3600);
    let begun = world.begin(Form::Entry(&e1p.entry_bytes())).await.unwrap();
    let credential = assertion(&mut world.a.passkey, &begun);
    world
        .finish_a3(begun.request_id, &credential, world.now)
        .await
        .unwrap();
    let RetrievedGroupApproval::Signed { sig, proposal, .. } =
        world.retrieve(begun.request_id).await
    else {
        panic!("the attempt is signed");
    };
    let merged = wire::Proposal::from_bytes(&proposal).unwrap();
    assert_eq!(merged.keys, vec![world.a.key.key()]);
    // The one signature is the key's own: the same bytes it would make.
    assert_eq!(sig, world.a.key.sign(&e1p.sign_digest()));
    assert_eq!(
        merged.op,
        SignedEntry::new(e1p).sign(&world.a.key).to_bytes()
    );
    assert_eq!(
        world.check(&merged.op, &merged.keys).unwrap_err(),
        Reason::RuleNotMet
    );
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn wrong_verifier_at_retrieve(pool: PgPool) {
    let mut world = world(pool).await;
    let begun = world
        .begin(Form::Proposal(&world.e1_by_kb()))
        .await
        .unwrap();
    let credential = assertion(&mut world.a.passkey, &begun);
    world
        .finish_a3(begun.request_id, &credential, world.now)
        .await
        .unwrap();
    let wrong = world
        .store
        .retrieve_group_approval(begun.request_id, "another", world.now)
        .await;
    let missing = world
        .store
        .retrieve_group_approval(Uuid::new_v4(), VERIFIER, world.now)
        .await;
    assert_eq!(wrong.clone().unwrap_err().name, "unknown-attempt");
    assert_eq!(wrong.unwrap_err(), missing.unwrap_err());
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn sole_managed_owner_founds_a_group(pool: PgPool) {
    let mut world = world(pool).await;
    let f0 = sole_founding(&world, vec![world.a.key.key()]);
    let begun = begin_founding(&world, &f0, None).await.unwrap();
    let no_bundle: bool = sqlx::query_scalar(
        "SELECT bundle IS NULL FROM group_approval_attempts WHERE request_id = $1",
    )
    .bind(begun.request_id)
    .fetch_one(&world.pool)
    .await
    .unwrap();
    assert!(no_bundle);
    let credential = assertion(&mut world.a.passkey, &begun);
    world
        .finish_a3(begun.request_id, &credential, world.now)
        .await
        .unwrap();
    let RetrievedGroupApproval::Signed { proposal, .. } = world.retrieve(begun.request_id).await
    else {
        panic!("the attempt is signed");
    };
    let merged = wire::Proposal::from_bytes(&proposal).unwrap();
    assert_eq!(merged.keys, vec![world.a.key.key()]);
    check_founding(&f0.xid(), &merged.op, &merged.keys).expect("approved for GF");
}

// ---------------------------------------------------------------------------
// Requirement: The development stand-in is marked and cannot cross
// ---------------------------------------------------------------------------

impl World {
    async fn begin_dev(
        &self,
        form: Form<'_>,
        dev_enabled: bool,
    ) -> Result<BegunGroupApproval, GroupApprovalError> {
        self.begin_with(
            self.a.xid,
            self.group,
            form,
            Some(&self.log),
            GroupApprovalProof::Dev,
            dev_enabled,
            self.now,
        )
        .await
    }
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn dev_begin_without_the_flag(pool: PgPool) {
    let world = world(pool).await;
    let body = begin_body(&world, &world.e1_by_kb(), "dev");
    let (status, answer) = send(
        &world.app(false),
        "POST",
        "/group-approval/begin",
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json(&answer)["error"], "proof-unavailable");
    assert_eq!(world.rows().await, 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn dev_finish_without_the_flag(pool: PgPool) {
    let world = world(pool).await;
    for body in [
        None,
        Some(serde_json::json!({})),
        Some(serde_json::json!({ "request_id": Uuid::new_v4(), "consent_digest": "AA" })),
    ] {
        let (status, _) = send(
            &world.app(false),
            "POST",
            "/group-approval/finish/dev",
            body,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn dev_row_left_behind(pool: PgPool) {
    let mut world = world(pool).await;
    let e1 = world.e1_by_kb();
    let dev = world.begin_dev(Form::Proposal(&e1), true).await.unwrap();
    // The server is now running without the development flag.
    let app = world.app(false);
    let body = serde_json::json!({
        "request_id": dev.request_id,
        "consent_digest": URL_SAFE_NO_PAD.encode(dev.consent_digest),
    });
    let (status, _) = send(&app, "POST", "/group-approval/finish/dev", Some(body)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // A real assertion by A's passkey, posted for the dev attempt.
    let a3 = world.begin(Form::Proposal(&e1)).await.unwrap();
    let credential = assertion(&mut world.a.passkey, &a3);
    let body = serde_json::json!({ "request_id": dev.request_id, "credential": credential });
    let (status, answer) = send(&app, "POST", "/group-approval/finish/a3", Some(body)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json(&answer)["error"], "wrong-proof");
    assert!(world.untouched(dev.request_id).await);
    assert_eq!(
        world
            .custody_events(world.a.xid, "group_approval_dev")
            .await,
        0
    );
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn dev_attempt_signs(pool: PgPool) {
    let world = world(pool).await;
    let app = world.app(true);
    let body = begin_body(&world, &world.e1_by_kb(), "dev");
    let (status, answer) = send(&app, "POST", "/group-approval/begin", Some(body)).await;
    assert_eq!(status, StatusCode::OK);
    let begun = json(&answer);
    assert!(begun.get("options").is_none());
    let request_id: Uuid = serde_json::from_value(begun["request_id"].clone()).unwrap();
    let body = serde_json::json!({
        "request_id": request_id,
        "consent_digest": begun["consent_digest"],
    });
    let (status, answer) = send(&app, "POST", "/group-approval/finish/dev", Some(body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json(&answer), serde_json::json!({ "state": "signed" }));
    let body = serde_json::json!({ "request_id": request_id, "verifier": VERIFIER });
    let (status, answer) = send(&app, "POST", "/group-approval/retrieve", Some(body)).await;
    assert_eq!(status, StatusCode::OK);
    let got = json(&answer);
    assert_eq!(got["state"], "signed");
    let sig: [u8; 64] = URL_SAFE_NO_PAD
        .decode(got["sig"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let verifying = group_key::ed25519_key(&world.a.key.public()).unwrap();
    assert!(group_key::verify_strict(
        &verifying,
        &world.e1().sign_digest(),
        &sig
    ));
    assert_eq!(
        world
            .custody_events(world.a.xid, "group_approval_dev")
            .await,
        1
    );
    let consents: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM consent_log WHERE xid = $1")
        .bind(world.a.xid.as_bytes().as_slice())
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(consents, 0);
    // The page marks it.
    let path = format!("/group-approval/{request_id}");
    let (_, html) = send(&app, "GET", &path, None).await;
    assert!(
        String::from_utf8(html)
            .unwrap()
            .contains("Development attempt")
    );
    let stored: (String, bool) = sqlx::query_as(
        "SELECT proof, webauthn_options IS NULL FROM group_approval_attempts
         WHERE request_id = $1",
    )
    .bind(request_id)
    .fetch_one(&world.pool)
    .await
    .unwrap();
    assert_eq!(stored, ("dev".to_string(), true));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn dev_route_given_an_a3_attempt(pool: PgPool) {
    let world = world(pool).await;
    let begun = world
        .begin(Form::Proposal(&world.e1_by_kb()))
        .await
        .unwrap();
    refused(
        world
            .finish_dev(begun.request_id, &begun.consent_digest)
            .await,
        "wrong-proof",
    );
    assert!(world.untouched(begun.request_id).await);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn dev_finish_with_another_attempts_digest(pool: PgPool) {
    let world = world(pool).await;
    let t1 = world
        .begin_dev(Form::Proposal(&world.e1_by_kb()), true)
        .await
        .unwrap();
    let e1_prime =
        SignedEntry::new(world.delegate(D2, &world.kb, world.now + 3600)).sign(&world.kb);
    let t2 = world
        .begin_dev(Form::Proposal(&proposal(&e1_prime)), true)
        .await
        .unwrap();
    refused(
        world.finish_dev(t1.request_id, &t2.consent_digest).await,
        "wrong-digest",
    );
    assert!(world.untouched(t1.request_id).await);
}

// ---------------------------------------------------------------------------
// Requirement: One managed key, three payloads, kept apart by shape
// (the three payload tests are beside their builders in identikey-keys)
// ---------------------------------------------------------------------------

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn managed_key_still_reported_as_held(pool: PgPool) {
    let mut world = world(pool).await;
    let begun = world
        .begin(Form::Proposal(&world.e1_by_kb()))
        .await
        .unwrap();
    let credential = assertion(&mut world.a.passkey, &begun);
    world
        .finish_a3(begun.request_id, &credential, world.now)
        .await
        .unwrap();
    let held = world.store.managed_ed25519_publics().await.unwrap();
    assert!(held.contains(&world.a.key.public()));
}

/// The operator's prune removes attempts a day past their expiry, and no
/// others.
#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn prune_removes_only_old_attempts(pool: PgPool) {
    let world = world(pool).await;
    let begun = world
        .begin(Form::Proposal(&world.e1_by_kb()))
        .await
        .unwrap();
    assert_eq!(
        world
            .store
            .prune_group_approvals(begun.exp + 86_399)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        world
            .store
            .prune_group_approvals(begun.exp + 86_400)
            .await
            .unwrap(),
        1
    );
    assert_eq!(world.rows().await, 0);
}
