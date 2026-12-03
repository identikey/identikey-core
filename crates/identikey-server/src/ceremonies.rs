//! WebAuthn registration and assertion (`add-passkey-ceremonies`).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine;
use identikey_keys::{
    ADD_DEVICE_ACTION, AccessLevel, ConsentAppend, ConsentResult, KeysStore, ProofKind,
    SshGitInsert, StoreError, Xid, XidError, accept_passkey_counter,
    authentication_state_for_assertion, passkey_for_assertion,
};
use identikey_oidc::PendingAuthorization;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use webauthn_rs::prelude::{
    DiscoverableAuthentication, DiscoverableKey, Passkey, PasskeyAuthentication,
    PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential, Webauthn,
};

use crate::webauthn::WebAuthnConfig;

const SESSION_TTL: Duration = Duration::from_secs(300);

#[derive(Debug, thiserror::Error)]
pub enum CeremonyError {
    #[error("unknown or expired ceremony")]
    UnknownSession,
    #[error("account not found")]
    UnknownAccount,
    #[error("credential not found")]
    UnknownCredential,
    #[error("credential belongs to another account")]
    ForeignCredential,
    #[error("ssh_git requires a fresh A3 assertion, not Elect")]
    ElectCannotAddDevice,
    #[error("webauthn: {0}")]
    Webauthn(String),
    #[error("store: {0}")]
    Store(#[from] StoreError),
    #[error("xid: {0}")]
    Xid(#[from] XidError),
    #[error("lock poisoned")]
    Poison,
}

/// Stable WebAuthn user.id for an XID (same XID → same UUID, like the TS suite).
#[must_use]
pub fn xid_user_id(xid: Xid) -> Uuid {
    Uuid::new_v5(&Uuid::NAMESPACE_URL, xid.as_bytes())
}

enum AssertKind {
    Known(PasskeyAuthentication),
    Discoverable(DiscoverableAuthentication),
}

/// A device-code approval is a fresh assertion bound to one user code.
#[derive(Clone)]
pub struct DeviceAssertionBind {
    pub user_code: String,
    pub challenge: Vec<u8>,
}

pub struct FinishedAssertion {
    pub xid: Xid,
    pub credential_id: Vec<u8>,
    pub pending: Option<PendingAuthorization>,
    pub device: Option<DeviceAssertionBind>,
}

enum InFlight {
    Register {
        xid: Xid,
        state: PasskeyRegistration,
        expires_at: Instant,
    },
    Assert {
        xid: Option<Xid>,
        kind: AssertKind,
        pending: Option<PendingAuthorization>,
        device: Option<DeviceAssertionBind>,
        expires_at: Instant,
    },
}

pub struct CeremonyHub {
    webauthn: Webauthn,
    sessions: Mutex<HashMap<String, InFlight>>,
}

impl CeremonyHub {
    pub fn new(cfg: &WebAuthnConfig) -> Result<Self, crate::webauthn::Error> {
        Ok(Self {
            webauthn: cfg.verifier()?,
            sessions: Mutex::new(HashMap::new()),
        })
    }

    #[must_use]
    pub fn verifier(&self) -> &Webauthn {
        &self.webauthn
    }

    #[allow(
        clippy::unwrap_used,
        reason = "http://localhost is a valid webauthn-rs RP origin"
    )]
    pub fn from_config(cfg: &WebAuthnConfig) -> Self {
        Self::new(cfg).unwrap_or_else(|_| {
            let fallback = WebAuthnConfig {
                rp_id: "localhost".into(),
                expected_origins: vec!["http://localhost".into()],
            };
            Self::new(&fallback).unwrap()
        })
    }

    fn session_id() -> String {
        Uuid::new_v4().as_simple().to_string()
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, HashMap<String, InFlight>>, CeremonyError> {
        self.sessions.lock().map_err(|_| CeremonyError::Poison)
    }

    pub async fn begin_register(
        &self,
        store: &KeysStore,
        xid: Xid,
    ) -> Result<(String, serde_json::Value), CeremonyError> {
        if store.get_account(xid).await?.is_none() {
            return Err(CeremonyError::UnknownAccount);
        }
        let exclude: Vec<_> = store
            .list_passkeys(xid)
            .await?
            .into_iter()
            .map(|row| row.credential_id.into())
            .collect();
        let exclude = if exclude.is_empty() {
            None
        } else {
            Some(exclude)
        };
        let name = xid.to_string();
        let (ccr, state) = self
            .webauthn
            .start_passkey_registration(xid_user_id(xid), &name, &name, exclude)
            .map_err(|e| CeremonyError::Webauthn(e.to_string()))?;
        let session = Self::session_id();
        self.lock()?.insert(
            session.clone(),
            InFlight::Register {
                xid,
                state,
                expires_at: Instant::now() + SESSION_TTL,
            },
        );
        Ok((session, client_public_key(&ccr)?))
    }

    pub async fn finish_register(
        &self,
        store: &KeysStore,
        session: &str,
        xid: Xid,
        credential: RegisterPublicKeyCredential,
        nickname: Option<&str>,
    ) -> Result<Vec<u8>, CeremonyError> {
        if store.get_account(xid).await?.is_none() {
            return Err(CeremonyError::UnknownAccount);
        }
        let inflight = self.lock()?.remove(session);
        let Some(InFlight::Register {
            xid: bound,
            state,
            expires_at,
        }) = inflight
        else {
            return Err(CeremonyError::UnknownSession);
        };
        if Instant::now() >= expires_at || bound != xid {
            return Err(CeremonyError::UnknownSession);
        }
        let passkey = self
            .webauthn
            .finish_passkey_registration(&credential, &state)
            .map_err(|e| CeremonyError::Webauthn(e.to_string()))?;
        // Read presentation metadata only after webauthn-rs has verified the
        // same response. It is stored as a UX hint and never affects acceptance.
        let (aaguid, backed_up) =
            registration_presentation_metadata(credential.response.attestation_object.as_ref());
        let json =
            serde_json::to_vec(&passkey).map_err(|e| CeremonyError::Webauthn(e.to_string()))?;
        let credential_id = passkey.cred_id().as_slice().to_vec();
        store
            .insert_passkey_with_metadata(
                xid,
                passkey.cred_id().as_slice(),
                &json,
                0,
                aaguid,
                backed_up,
                nickname,
            )
            .await?;
        Ok(credential_id)
    }

    pub async fn begin_assert(
        &self,
        store: &KeysStore,
        xid: Option<Xid>,
        pending: Option<PendingAuthorization>,
    ) -> Result<(String, serde_json::Value), CeremonyError> {
        let (rcr, kind) = if let Some(xid) = xid {
            let passkeys = load_passkeys(store, xid).await?;
            if passkeys.is_empty() {
                return Err(CeremonyError::UnknownCredential);
            }
            let (rcr, state) = self
                .webauthn
                .start_passkey_authentication(&passkeys)
                .map_err(|e| CeremonyError::Webauthn(e.to_string()))?;
            (rcr, AssertKind::Known(state))
        } else {
            let (rcr, state) = self
                .webauthn
                .start_discoverable_authentication()
                .map_err(|e| CeremonyError::Webauthn(e.to_string()))?;
            (rcr, AssertKind::Discoverable(state))
        };
        let session = Self::session_id();
        self.lock()?.insert(
            session.clone(),
            InFlight::Assert {
                xid,
                kind,
                pending,
                device: None,
                expires_at: Instant::now() + SESSION_TTL,
            },
        );
        Ok((session, client_public_key(&rcr)?))
    }

    /// Discoverable assertion whose challenge is stored on the device-code row.
    pub async fn begin_device_assert(
        &self,
        user_code: &str,
    ) -> Result<(String, serde_json::Value, Vec<u8>), CeremonyError> {
        let (rcr, state) = self
            .webauthn
            .start_discoverable_authentication()
            .map_err(|e| CeremonyError::Webauthn(e.to_string()))?;
        let public_key = client_public_key(&rcr)?;
        let challenge = webauthn_challenge(&public_key)?;
        let session = Self::session_id();
        self.lock()?.insert(
            session.clone(),
            InFlight::Assert {
                xid: None,
                kind: AssertKind::Discoverable(state),
                pending: None,
                device: Some(DeviceAssertionBind {
                    user_code: user_code.to_owned(),
                    challenge: challenge.clone(),
                }),
                expires_at: Instant::now() + SESSION_TTL,
            },
        );
        Ok((session, public_key, challenge))
    }

    pub async fn finish_assert(
        &self,
        store: &KeysStore,
        session: &str,
        credential: PublicKeyCredential,
    ) -> Result<FinishedAssertion, CeremonyError> {
        let inflight = self.lock()?.remove(session);
        let Some(InFlight::Assert {
            xid: bound,
            kind,
            pending,
            device,
            expires_at,
        }) = inflight
        else {
            return Err(CeremonyError::UnknownSession);
        };
        if Instant::now() >= expires_at {
            return Err(CeremonyError::UnknownSession);
        }

        let cred_id = credential.get_credential_id().to_vec();
        let stored = store
            .get_passkey_by_credential_id(&cred_id)
            .await?
            .ok_or(CeremonyError::UnknownCredential)?;
        if let Some(bound) = bound {
            if bound != stored.xid {
                return Err(CeremonyError::ForeignCredential);
            }
        }
        let passkey: Passkey = serde_json::from_slice(&stored.passkey_json)
            .map_err(|e| CeremonyError::Webauthn(e.to_string()))?;
        let passkey =
            passkey_for_assertion(passkey).map_err(|e| CeremonyError::Webauthn(e.to_string()))?;

        let result = match kind {
            AssertKind::Known(state) => self
                .webauthn
                .finish_passkey_authentication(&credential, &state)
                .map_err(|e| CeremonyError::Webauthn(e.to_string()))?,
            AssertKind::Discoverable(state) => {
                let dk: DiscoverableKey = passkey.clone().into();
                self.webauthn
                    .finish_discoverable_authentication(&credential, state, &[dk])
                    .map_err(|e| CeremonyError::Webauthn(e.to_string()))?
            }
        };
        if !accept_passkey_counter(&cred_id, stored.sign_counter, result.counter()) {
            return Err(CeremonyError::Webauthn(
                "sign counter did not increase".into(),
            ));
        }
        store
            .update_passkey_sign_counter(&cred_id, i64::from(result.counter()))
            .await?;
        Ok(FinishedAssertion {
            xid: stored.xid,
            credential_id: cred_id,
            pending,
            device,
        })
    }

    /// Start an A3 assertion whose verifier state is persisted by the managed
    /// challenge attempt rather than held in this process's session map.
    pub async fn begin_managed_assert(
        &self,
        store: &KeysStore,
        xid: Xid,
    ) -> Result<(serde_json::Value, Vec<u8>), CeremonyError> {
        let passkeys = load_passkeys(store, xid).await?;
        if passkeys.is_empty() {
            return Err(CeremonyError::UnknownCredential);
        }
        let (challenge, state) = self
            .webauthn
            .start_passkey_authentication(&passkeys)
            .map_err(|e| CeremonyError::Webauthn(e.to_string()))?;
        let state = authentication_state_for_assertion(state)
            .map_err(|e| CeremonyError::Webauthn(e.to_string()))?;
        let state =
            serde_json::to_vec(&state).map_err(|e| CeremonyError::Webauthn(e.to_string()))?;
        Ok((client_public_key(&challenge)?, state))
    }

    /// The account's passkeys, for [`Self::start_group_assert`].
    pub async fn group_assert_passkeys(
        &self,
        store: &KeysStore,
        xid: Xid,
    ) -> Result<Vec<Passkey>, CeremonyError> {
        load_passkeys(store, xid).await
    }

    /// Start a passkey assertion for the group approval ceremony. Its
    /// challenge is not the library's: it is the consent digest, which names
    /// the attempt and the entry. Returns the request options and the
    /// serialized verifier state, both carrying that digest.
    pub fn start_group_assert(
        &self,
        passkeys: &[Passkey],
        consent_digest: &[u8; 32],
    ) -> Result<(serde_json::Value, Vec<u8>), CeremonyError> {
        use base64::Engine as _;
        let webauthn = |e: &dyn std::fmt::Display| CeremonyError::Webauthn(e.to_string());
        let (challenge, state) = self
            .webauthn
            .start_passkey_authentication(passkeys)
            .map_err(|e| webauthn(&e))?;
        let state = authentication_state_for_assertion(state).map_err(|e| webauthn(&e))?;
        let state = identikey_keys::authentication_state_with_challenge(state, consent_digest)
            .map_err(|e| webauthn(&e))?;
        let mut options = client_public_key(&challenge)?;
        let Some(slot) = options.get_mut("challenge") else {
            return Err(CeremonyError::Webauthn("options have no challenge".into()));
        };
        *slot = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(consent_digest)
            .into();
        let state = serde_json::to_vec(&state).map_err(|e| webauthn(&e))?;
        Ok((options, state))
    }

    /// Verify an A3 assertion against the exact state loaded from its durable
    /// managed challenge attempt.
    pub async fn finish_managed_assert(
        &self,
        store: &KeysStore,
        xid: Xid,
        state_bytes: &[u8],
        credential: PublicKeyCredential,
    ) -> Result<(Uuid, Vec<u8>), CeremonyError> {
        let state: PasskeyAuthentication = serde_json::from_slice(state_bytes)
            .map_err(|e| CeremonyError::Webauthn(e.to_string()))?;
        let proof =
            serde_json::to_vec(&credential).map_err(|e| CeremonyError::Webauthn(e.to_string()))?;
        let cred_id = credential.get_credential_id().to_vec();
        let stored = store
            .get_passkey_by_credential_id(&cred_id)
            .await?
            .ok_or(CeremonyError::UnknownCredential)?;
        if stored.xid != xid {
            return Err(CeremonyError::UnknownCredential);
        }
        let result = self
            .webauthn
            .finish_passkey_authentication(&credential, &state)
            .map_err(|e| CeremonyError::Webauthn(e.to_string()))?;
        if !accept_passkey_counter(&cred_id, stored.sign_counter, result.counter()) {
            return Err(CeremonyError::Webauthn(
                "sign counter did not increase".into(),
            ));
        }
        store
            .update_passkey_sign_counter(&cred_id, i64::from(result.counter()))
            .await?;
        Ok((store.passkey_id(&cred_id).await?, proof))
    }

    /// Finish a WebAuthn assertion and insert `kind = ssh_git`.
    ///
    /// Elect-only (missing assertion, or an OIDC-login session) is refused.
    /// The private SSH key is never sent here — `device_public_key` only.
    pub async fn add_ssh_git_device(
        &self,
        store: &KeysStore,
        session: &str,
        credential: PublicKeyCredential,
        device_public_key: &[u8],
        nickname: Option<&str>,
    ) -> Result<(Xid, Uuid), CeremonyError> {
        let cred_id = credential.get_credential_id().to_vec();
        let proof_bytes =
            serde_json::to_vec(&credential).map_err(|e| CeremonyError::Webauthn(e.to_string()))?;
        let finished = self.finish_assert(store, session, credential).await?;
        if finished.pending.is_some() || finished.device.is_some() {
            return Err(CeremonyError::ElectCannotAddDevice);
        }
        let xid = finished.xid;
        let passkey_id = store.passkey_id(&cred_id).await?;
        let id = store
            .insert_ssh_git(SshGitInsert {
                xid,
                device_public_key,
                nickname,
                consent: ConsentAppend {
                    xid,
                    action: ADD_DEVICE_ACTION,
                    audience: Some("mjolnir-hosted-being"),
                    purpose: Some("ssh git-signing device"),
                    access_level: AccessLevel::A3,
                    credential_id: Some(passkey_id),
                    proof_kind: ProofKind::WebauthnAssertion,
                    proof_bytes: &proof_bytes,
                    result: ConsentResult::Signed,
                },
            })
            .await?;
        Ok((xid, id))
    }
}

pub(crate) fn webauthn_challenge(public_key: &serde_json::Value) -> Result<Vec<u8>, CeremonyError> {
    let raw = public_key
        .get("challenge")
        .and_then(|value| value.as_str())
        .ok_or_else(|| CeremonyError::Webauthn("missing assertion challenge".into()))?;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(raw)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(raw))
        .map_err(|_| CeremonyError::Webauthn("assertion challenge is not base64url".into()))
}

fn client_public_key(challenge: &impl Serialize) -> Result<serde_json::Value, CeremonyError> {
    let value =
        serde_json::to_value(challenge).map_err(|e| CeremonyError::Webauthn(e.to_string()))?;
    let public_key = match value {
        serde_json::Value::Object(mut map) => map
            .remove("publicKey")
            .unwrap_or(serde_json::Value::Object(map)),
        other => other,
    };
    Ok(passkey_manager_compat(public_key))
}

/// Extract AAGUID and the backup-state bit from verified registration authData.
/// Malformed data degrades to absent presentation metadata.
fn registration_presentation_metadata(attestation_object: &[u8]) -> (Option<[u8; 16]>, bool) {
    const FLAGS_OFFSET: usize = 32;
    const AAGUID_START: usize = 37;
    const AAGUID_END: usize = 53;
    const ATTESTED_CREDENTIAL_DATA: u8 = 0x40;
    const BACKUP_STATE: u8 = 0x10;

    let Ok(serde_cbor_2::Value::Map(fields)) =
        serde_cbor_2::from_slice::<serde_cbor_2::Value>(attestation_object)
    else {
        return (None, false);
    };
    let auth_data = fields
        .into_iter()
        .find_map(|(key, value)| match (key, value) {
            (serde_cbor_2::Value::Text(key), serde_cbor_2::Value::Bytes(bytes))
                if key == "authData" =>
            {
                Some(bytes)
            }
            _ => None,
        });
    let Some(auth_data) = auth_data else {
        return (None, false);
    };
    let Some(flags) = auth_data.get(FLAGS_OFFSET).copied() else {
        return (None, false);
    };
    let backed_up = flags & BACKUP_STATE != 0;
    if flags & ATTESTED_CREDENTIAL_DATA == 0 {
        return (None, backed_up);
    }
    let aaguid = auth_data
        .get(AAGUID_START..AAGUID_END)
        .and_then(|bytes| bytes.try_into().ok());
    (aaguid, backed_up)
}

/// Options 1Password (and iCloud / Google Password Manager) can intercept.
///
/// Creation and request options always send exactly `client-device`, `hybrid`,
/// `security-key`, in that order, as hints. Omit `authenticatorAttachment` so
/// synced passkey providers remain available. Discoverable credentials are
/// required so usernameless login works from a vault.
fn passkey_manager_compat(mut public_key: serde_json::Value) -> serde_json::Value {
    let Some(obj) = public_key.as_object_mut() else {
        return public_key;
    };
    obj.insert(
        "hints".into(),
        serde_json::json!(["client-device", "hybrid", "security-key"]),
    );
    let creation = obj.contains_key("user");
    if creation {
        let mut selection = obj
            .remove("authenticatorSelection")
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        selection.remove("authenticatorAttachment");
        selection.insert("residentKey".into(), serde_json::json!("required"));
        selection.insert("requireResidentKey".into(), serde_json::json!(true));
        selection.insert("userVerification".into(), serde_json::json!("required"));
        obj.insert(
            "authenticatorSelection".into(),
            serde_json::Value::Object(selection),
        );
    } else if let Some(selection) = obj.get_mut("authenticatorSelection")
        && let Some(sel) = selection.as_object_mut()
    {
        sel.remove("authenticatorAttachment");
        sel.insert("userVerification".into(), serde_json::json!("required"));
    }
    public_key
}

async fn load_passkeys(store: &KeysStore, xid: Xid) -> Result<Vec<Passkey>, CeremonyError> {
    let mut out = Vec::new();
    for row in store.list_passkeys(xid).await? {
        if let Ok(pk) = serde_json::from_slice::<Passkey>(&row.passkey_json) {
            out.push(
                passkey_for_assertion(pk).map_err(|e| CeremonyError::Webauthn(e.to_string()))?,
            );
        }
    }
    Ok(out)
}

#[derive(Debug, Deserialize)]
pub struct RegisterBegin {
    pub xid: String,
}

#[derive(Debug, Deserialize)]
pub struct RegisterFinish {
    pub session: String,
    pub xid: String,
    pub credential: RegisterPublicKeyCredential,
    pub nickname: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AssertBegin {
    pub xid: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AssertFinish {
    pub session: String,
    pub credential: PublicKeyCredential,
    /// Device approval requires an explicit confirm. Login ignores this.
    #[serde(default)]
    pub confirmed: bool,
}

#[derive(Debug, Deserialize)]
pub struct AddSshGit {
    pub session: Option<String>,
    pub credential: Option<PublicKeyCredential>,
    pub elect_signature: Option<String>,
    pub device_public_key: String,
    pub nickname: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RevokeSshGit {
    pub xid: String,
    pub credential_id: Uuid,
}

#[derive(Debug, Serialize)]
pub struct CeremonyOptions {
    pub session: String,
    #[serde(rename = "publicKey")]
    pub public_key: serde_json::Value,
}

/// Registration options after hosted signup created the C2 account.
#[derive(Debug, Serialize)]
pub struct SignupOptions {
    pub xid: String,
    pub session: String,
    #[serde(rename = "publicKey")]
    pub public_key: serde_json::Value,
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "panicking on failure is the assertion in a test"
)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn passkey_legibility_extracts_verified_registration_metadata() {
        let expected = [0x42; 16];
        let mut auth_data = vec![0; 32];
        auth_data.push(0x40 | 0x10); // attested credential data + backup state
        auth_data.extend_from_slice(&[0; 4]);
        auth_data.extend_from_slice(&expected);
        let value = serde_cbor_2::Value::Map(BTreeMap::from([(
            serde_cbor_2::Value::Text("authData".into()),
            serde_cbor_2::Value::Bytes(auth_data),
        )]));
        let encoded = serde_cbor_2::to_vec(&value).unwrap();

        assert_eq!(
            registration_presentation_metadata(&encoded),
            (Some(expected), true)
        );
    }

    /// The group approval ceremony sets the assertion challenge to a digest it
    /// derived. This pins where webauthn-rs keeps that challenge.
    #[test]
    fn group_approval_assertion_signs_the_derived_challenge() {
        use webauthn_authenticator_rs::{prelude::WebauthnAuthenticator, softpasskey::SoftPasskey};
        use webauthn_rs::prelude::{CreationChallengeResponse, RequestChallengeResponse};

        let hub = CeremonyHub::new(&WebAuthnConfig {
            rp_id: "auth.identikey.me".into(),
            expected_origins: vec!["https://auth.identikey.me".into()],
        })
        .unwrap();
        let origin = url::Url::parse("https://auth.identikey.me").unwrap();
        let mut authenticator = WebauthnAuthenticator::new(SoftPasskey::new(true));
        let (ccr, reg) = hub
            .verifier()
            .start_passkey_registration(Uuid::new_v4(), "a", "a", None)
            .unwrap();
        let mut options = client_public_key(&ccr).unwrap();
        let selection = options
            .get_mut("authenticatorSelection")
            .and_then(serde_json::Value::as_object_mut)
            .unwrap();
        selection.insert("residentKey".into(), "discouraged".into());
        selection.insert("requireResidentKey".into(), false.into());
        let registered = authenticator
            .do_registration(
                origin.clone(),
                CreationChallengeResponse {
                    public_key: serde_json::from_value(options).unwrap(),
                },
            )
            .unwrap();
        let passkey = hub
            .verifier()
            .finish_passkey_registration(&registered, &reg)
            .unwrap();

        let derived = [0x5a_u8; 32];
        let (rcr, library_state) = hub
            .verifier()
            .start_passkey_authentication(std::slice::from_ref(&passkey))
            .unwrap();
        let library_challenge =
            identikey_keys::authentication_state_challenge(&library_state).unwrap();
        assert_ne!(library_challenge, derived);
        let bound =
            identikey_keys::authentication_state_with_challenge(library_state.clone(), &derived)
                .unwrap();
        assert_eq!(
            identikey_keys::authentication_state_challenge(&bound).unwrap(),
            derived
        );
        let mut public_key = client_public_key(&rcr).unwrap();
        *public_key.get_mut("challenge").unwrap() =
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(derived)
                .into();
        let assertion = authenticator
            .do_authentication(
                origin,
                RequestChallengeResponse {
                    public_key: serde_json::from_value(public_key).unwrap(),
                    mediation: None,
                },
            )
            .unwrap();
        // The assertion's signed client data names the derived challenge.
        let client_data: serde_json::Value =
            serde_json::from_slice(assertion.response.client_data_json.as_ref()).unwrap();
        assert_eq!(
            webauthn_challenge(&client_data).unwrap(),
            derived,
            "the authenticator signed the derived challenge"
        );
        hub.verifier()
            .finish_passkey_authentication(&assertion, &bound)
            .expect("the bound state accepts the assertion over the derived challenge");
        assert!(
            hub.verifier()
                .finish_passkey_authentication(&assertion, &library_state)
                .is_err(),
            "the library's own challenge does not accept it"
        );
    }

    #[test]
    fn passkey_legibility_malformed_attestation_metadata_is_absent() {
        assert_eq!(
            registration_presentation_metadata(b"not cbor"),
            (None, false)
        );
    }
}
