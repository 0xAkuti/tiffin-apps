//! CTAP 2.1 authenticator: ES256 credentials, discoverable (passkeys) or not, a client PIN,
//! credential management, user presence. Security-critical.
//!
//! Every credential's key is the app's key-service key for purpose `fido` and an input made
//! from a random nonce and the relying party, so it exists only on this device, for this app,
//! for this relying party. A credential id (`2 || nonce || tag`) ends in a tag
//! (`SHA-256("tiffin.fido.id.v1\0" || public key)[..16]`): the device recognises its ids without
//! a list, since only the key service can produce the public key of a nonce. The key input is
//! `SHA-256(rpIdHash || nonce || generation)`; reset bumps the generation, so every older id
//! stops working. Ids of version 1 (`SHA-256(rpIdHash || nonce)`, before there was storage) work
//! while the generation is 0.
//!
//! Discoverable credentials also get a record on the device (`store.rs`): the nonce, the
//! relying party and the user. Creating one needs the PIN once a PIN is set (and browsers ask
//! to set one); non-discoverable ones don't (`makeCredUvNotRqd`).
//!
//! Attestation: `packed` self attestation (signed with the credential key), so no device-wide
//! key links a user's accounts. The signature counter is always 0 (WebAuthn: "no counter").

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::cbor::{self, Value, bytes, int, text};
use crate::pin::{KeyAgreement, Protocol};
use crate::store::{self, CONFIG_ID, Config, Credential, MAX_PIN_RETRIES, Store, StoreError};

/// This authenticator model (random, Tiffin FIDO app).
pub const AAGUID: [u8; 16] =
    [0xab, 0xab, 0x1c, 0x57, 0xc0, 0x60, 0x44, 0x4c, 0x93, 0x56, 0xe6, 0xd1, 0x6b, 0xe6, 0x96, 0x6c];

pub const CMD_MAKE_CREDENTIAL: u8 = 0x01;
pub const CMD_GET_ASSERTION: u8 = 0x02;
pub const CMD_GET_INFO: u8 = 0x04;
pub const CMD_CLIENT_PIN: u8 = 0x06;
pub const CMD_RESET: u8 = 0x07;
pub const CMD_GET_NEXT_ASSERTION: u8 = 0x08;
pub const CMD_CREDENTIAL_MANAGEMENT: u8 = 0x0a;
pub const CMD_SELECTION: u8 = 0x0b;
/// CTAP 2.1 preview's credential management (`FIDO_2_1_PRE`).
pub const CMD_CREDENTIAL_MANAGEMENT_PRE: u8 = 0x41;

pub const OK: u8 = 0x00;
pub const ERR_INVALID_COMMAND: u8 = 0x01;
pub const ERR_INVALID_PARAMETER: u8 = 0x02;
pub const ERR_INVALID_LENGTH: u8 = 0x03;
pub const ERR_INVALID_CBOR: u8 = 0x12;
pub const ERR_MISSING_PARAMETER: u8 = 0x14;
pub const ERR_CREDENTIAL_EXCLUDED: u8 = 0x19;
pub const ERR_UNSUPPORTED_ALGORITHM: u8 = 0x26;
pub const ERR_OPERATION_DENIED: u8 = 0x27;
pub const ERR_KEY_STORE_FULL: u8 = 0x28;
pub const ERR_UNSUPPORTED_OPTION: u8 = 0x2b;
pub const ERR_INVALID_OPTION: u8 = 0x2c;
pub const ERR_KEEPALIVE_CANCEL: u8 = 0x2d;
pub const ERR_NO_CREDENTIALS: u8 = 0x2e;
pub const ERR_USER_ACTION_TIMEOUT: u8 = 0x2f;
pub const ERR_NOT_ALLOWED: u8 = 0x30;
pub const ERR_PIN_INVALID: u8 = 0x31;
pub const ERR_PIN_BLOCKED: u8 = 0x32;
pub const ERR_PIN_AUTH_INVALID: u8 = 0x33;
pub const ERR_PIN_AUTH_BLOCKED: u8 = 0x34;
pub const ERR_PIN_NOT_SET: u8 = 0x35;
pub const ERR_PUAT_REQUIRED: u8 = 0x36;
pub const ERR_PIN_POLICY_VIOLATION: u8 = 0x37;
pub const ERR_INVALID_SUBCOMMAND: u8 = 0x3e;
pub const ERR_UNAUTHORIZED_PERMISSION: u8 = 0x40;
pub const ERR_OTHER: u8 = 0x7f;

/// COSE algorithm ES256.
const ES256: i128 = -7;
const PURPOSE_TAG: &[u8] = b"tiffin.fido.id.v1\0";
/// version, nonce, tag
pub const ID_LEN: usize = 1 + 32 + 16;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
/// Backup eligible and backed up: the device's keys come from recovery words.
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;

pub const MIN_PIN_LENGTH: usize = 4;
/// Wrong PINs in a row before the app must restart (CTAP: power cycle).
const MAX_CONSECUTIVE_FAILURES: u8 = 3;
/// A pinUvAuthToken lasts this long.
const TOKEN_LIFETIME_MS: u64 = 10 * 60 * 1000;
/// getNextAssertion and the credential management "next" commands, after the first.
const NEXT_TIMEOUT_MS: u64 = 30_000;
/// Reset works only this soon after the app started (CTAP: 10 s after power-up; the app
/// starts a few seconds after boot).
pub const RESET_WINDOW_MS: u64 = 30_000;
const MAX_CREDENTIALS_IN_LIST: usize = 8;

/// pinUvAuthToken permissions.
const PERM_MC: u8 = 0x01;
const PERM_GA: u8 = 0x02;
const PERM_CM: u8 = 0x04;

/// The key service, as the app sees it.
pub trait Keys {
    fn random(&mut self) -> Option<[u8; 32]>;
    /// P-256 public key (x || y) for `input`.
    fn public(&mut self, input: &[u8; 32]) -> Option<[u8; 64]>;
    /// ECDSA signature (r || s) of `digest` with the key for `input`.
    fn sign(&mut self, input: &[u8; 32], digest: &[u8; 32]) -> Option<[u8; 64]>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Up {
    Yes,
    Timeout,
    Cancelled,
    /// The device can't ask now (another app waits, or the app may not ask).
    Denied,
}

/// The user, as the app sees it: waits for a touch (sending keepalives, watching for CANCEL).
pub trait User {
    fn presence(&mut self) -> Up;
    /// Milliseconds since the app started.
    fn now_ms(&self) -> u64;
}

fn up_error(u: Up) -> u8 {
    match u {
        Up::Yes => OK,
        Up::Timeout => ERR_USER_ACTION_TIMEOUT,
        Up::Cancelled => ERR_KEEPALIVE_CANCEL,
        Up::Denied => ERR_OPERATION_DENIED,
    }
}

fn presence(user: &mut impl User) -> Result<(), u8> {
    match user.presence() {
        Up::Yes => Ok(()),
        u => Err(up_error(u)),
    }
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

/// The key-service input for a credential nonce at a relying party.
fn key_input(rp_hash: &[u8; 32], nonce: &[u8; 32], generation: u32) -> [u8; 32] {
    sha256(&[rp_hash, nonce, &generation.to_le_bytes()])
}

fn tag(public: &[u8; 64]) -> [u8; 16] { sha256(&[PURPOSE_TAG, public])[..16].try_into().unwrap() }

/// ASN.1 DER `ECDSA-Sig-Value` of r || s (WebAuthn wants DER).
pub fn der_signature(sig: &[u8; 64]) -> Vec<u8> {
    fn integer(x: &[u8]) -> Vec<u8> {
        let start = x.iter().position(|&b| b != 0).unwrap_or(x.len() - 1);
        let x = &x[start..];
        let pad = x[0] & 0x80 != 0;
        let mut out = vec![0x02, (x.len() + pad as usize) as u8];
        if pad {
            out.push(0);
        }
        out.extend_from_slice(x);
        out
    }
    let (r, s) = (integer(&sig[..32]), integer(&sig[32..]));
    let mut out = vec![0x30, (r.len() + s.len()) as u8];
    out.extend(r);
    out.extend(s);
    out
}

fn cose_key(public: &[u8; 64]) -> Value {
    Value::Map(vec![
        (int(1), int(2)),     // kty: EC2
        (int(3), int(ES256)), // alg
        (int(-1), int(1)),    // crv: P-256
        (int(-2), bytes(&public[..32])),
        (int(-3), bytes(&public[32..])),
    ])
}

fn reply(status: u8) -> Vec<u8> { vec![status] }

fn ok(v: Value) -> Vec<u8> {
    let mut out = vec![OK];
    cbor::encode(&v, &mut out);
    out
}

/// A map with its keys in CTAP's canonical order (shorter encodings first, then bytewise).
fn map(mut entries: Vec<(Value, Value)>) -> Value {
    entries.sort_by_cached_key(|(k, _)| {
        let e = cbor::to_vec(k);
        (e.len(), e)
    });
    Value::Map(entries)
}

fn descriptor(id: &[u8]) -> Value { map(vec![(text("id"), bytes(id)), (text("type"), text("public-key"))]) }

struct Token {
    value: Zeroizing<[u8; 32]>,
    permissions: u8,
    rp_id: Option<String>,
    issued: u64,
}

/// A credential found for a request: its key input and id, and its record if discoverable.
struct Found {
    input: [u8; 32],
    id: Vec<u8>,
    record: Option<(u16, Credential)>,
}

struct Next {
    rp_hash: [u8; 32],
    cdh: [u8; 32],
    flags: u8,
    rest: Vec<(u16, Credential)>,
    at: u64,
}

enum Enumeration {
    Rps(Vec<(String, [u8; 32])>, u64),
    Credentials(Vec<(u16, Credential)>, u64),
}

/// The authenticator. One per app run: the PIN key agreement, the pinUvAuthToken and the
/// state of multi-step commands live here, never on the device.
pub struct Authenticator {
    /// FLAG_BE | FLAG_BS when the device's keys come from recovery words, else 0.
    backup: u8,
    key_agreement: Option<KeyAgreement>,
    token: Option<Token>,
    failures: u8,
    next: Option<Next>,
    enumeration: Option<Enumeration>,
}

impl Default for Authenticator {
    fn default() -> Self { Self::new() }
}

impl Authenticator {
    pub fn new() -> Self {
        Authenticator { backup: 0, key_agreement: None, token: None, failures: 0, next: None, enumeration: None }
    }

    /// Whether credentials are reported as backed up (flags BE and BS): the device's keys come
    /// from recovery words, so a device set up with the same words has them too. Set before each
    /// request (setup may happen while the app runs); it can't change while credentials exist,
    /// since only a reset, which ends them all, changes how the keys are made.
    pub fn set_backup(&mut self, backed_up: bool) { self.backup = if backed_up { FLAG_BE | FLAG_BS } else { 0 }; }

    /// Handles one CTAP2 request (command byte + CBOR); returns status byte + CBOR.
    pub fn handle(&mut self, req: &[u8], keys: &mut impl Keys, user: &mut impl User, st: &mut impl Store) -> Vec<u8> {
        let Some((&cmd, body)) = req.split_first() else { return reply(ERR_INVALID_COMMAND) };
        if !matches!(cmd, CMD_GET_ASSERTION | CMD_GET_NEXT_ASSERTION) {
            self.next = None;
        }
        if !matches!(cmd, CMD_CREDENTIAL_MANAGEMENT | CMD_CREDENTIAL_MANAGEMENT_PRE) {
            self.enumeration = None;
        }
        let params = || -> Result<Value, u8> {
            let v = cbor::decode(body).map_err(|_| ERR_INVALID_CBOR)?;
            if v.as_map().is_none() {
                return Err(ERR_INVALID_CBOR);
            }
            Ok(v)
        };
        let mut env = Env { keys, user, st };
        let result = match cmd {
            CMD_GET_INFO => Ok(self.get_info(&mut env)),
            CMD_MAKE_CREDENTIAL => params().and_then(|p| self.make_credential(&p, &mut env)),
            CMD_GET_ASSERTION => params().and_then(|p| self.get_assertion(&p, &mut env)),
            CMD_GET_NEXT_ASSERTION => self.get_next_assertion(&mut env),
            CMD_CLIENT_PIN => params().and_then(|p| self.client_pin(&p, &mut env)),
            CMD_CREDENTIAL_MANAGEMENT | CMD_CREDENTIAL_MANAGEMENT_PRE => {
                params().and_then(|p| self.credential_management(&p, &mut env))
            }
            CMD_RESET => self.reset(&mut env),
            CMD_SELECTION => presence(env.user).map(|_| reply(OK)),
            _ => Err(ERR_INVALID_COMMAND),
        };
        result.unwrap_or_else(reply)
    }
}

struct Env<'a, K, U, S> {
    keys: &'a mut K,
    user: &'a mut U,
    st: &'a mut S,
}

impl<K: Keys, U: User, S: Store> Env<'_, K, U, S> {
    fn config(&mut self) -> Result<Config, u8> {
        match self.st.read(CONFIG_ID).map_err(|_| ERR_OTHER)? {
            None => Ok(Config::default()),
            // a config that doesn't parse is a bug or tampering: refuse rather than drop the PIN
            Some(b) => Config::decode(&b).ok_or(ERR_OTHER),
        }
    }

    fn save_config(&mut self, c: &Config) -> Result<(), u8> { self.st.write(CONFIG_ID, &c.encode()).map_err(|_| ERR_OTHER) }

    /// Every discoverable credential, with its record id.
    fn credentials(&mut self) -> Result<Vec<(u16, Credential)>, u8> {
        let mut out = Vec::new();
        for id in self.st.list().map_err(|_| ERR_OTHER)? {
            if id == CONFIG_ID {
                continue;
            }
            if let Some(c) = self.st.read(id).map_err(|_| ERR_OTHER)?.as_deref().and_then(Credential::decode) {
                out.push((id, c));
            }
        }
        Ok(out)
    }

    /// The id of a credential with `nonce` in the current generation.
    fn credential_id(&mut self, rp_hash: &[u8; 32], nonce: &[u8; 32], generation: u32) -> Option<([u8; 32], Vec<u8>)> {
        let input = key_input(rp_hash, nonce, generation);
        let public = self.keys.public(&input)?;
        Some((input, [&[2u8][..], nonce, &tag(&public)].concat()))
    }

    /// The key-service input of `id` if it is one of this device's credentials for `rp_hash`.
    fn check_id(&mut self, rp_hash: &[u8; 32], id: &[u8], generation: u32) -> Option<[u8; 32]> {
        if id.len() != ID_LEN {
            return None;
        }
        let nonce: [u8; 32] = id[1..33].try_into().unwrap();
        let input = match id[0] {
            1 if generation == 0 => sha256(&[rp_hash, &nonce]),
            2 => key_input(rp_hash, &nonce, generation),
            _ => return None,
        };
        let public = self.keys.public(&input)?;
        // not secret: the tag is public once the id is
        (tag(&public)[..] == id[33..]).then_some(input)
    }
}

/// Options map: (uv requested, up value, rk requested); errors for wrong types.
fn options(o: Option<&Value>) -> Result<(bool, Option<bool>, bool), u8> {
    let Some(o) = o else { return Ok((false, None, false)) };
    let Some(m) = o.as_map() else { return Err(ERR_INVALID_CBOR) };
    let (mut uv, mut up, mut rk) = (false, None, false);
    for (k, v) in m {
        let b = v.as_bool();
        match k.as_text() {
            Some("uv") => uv = b.ok_or(ERR_INVALID_CBOR)?,
            Some("up") => up = Some(b.ok_or(ERR_INVALID_CBOR)?),
            Some("rk") => rk = b.ok_or(ERR_INVALID_CBOR)?,
            _ => {}
        }
    }
    Ok((uv, up, rk))
}

fn hash32(v: Option<&Value>) -> Result<[u8; 32], u8> {
    let b = v.ok_or(ERR_MISSING_PARAMETER)?.as_bytes().ok_or(ERR_INVALID_CBOR)?;
    b.try_into().map_err(|_| ERR_INVALID_PARAMETER)
}

/// Credential descriptors of an allow or exclude list: the ids of type `public-key`.
fn descriptor_ids(v: Option<&Value>) -> Result<Vec<&[u8]>, u8> {
    let Some(v) = v else { return Ok(Vec::new()) };
    let a = v.as_array().ok_or(ERR_INVALID_CBOR)?;
    let mut ids = Vec::new();
    for d in a {
        let id = d.get_text("id").and_then(Value::as_bytes).ok_or(ERR_INVALID_CBOR)?;
        let ty = d.get_text("type").and_then(Value::as_text).ok_or(ERR_INVALID_CBOR)?;
        if ty == "public-key" {
            ids.push(id);
        }
    }
    Ok(ids)
}

fn opt_text(v: Option<&Value>) -> Result<Option<&str>, u8> {
    v.map(|v| v.as_text().ok_or(ERR_INVALID_CBOR)).transpose()
}

/// The PIN in a decrypted `newPinEnc`: 64 bytes, the PIN then zeros.
fn padded_pin(p: &[u8]) -> Result<&[u8], u8> {
    if p.len() != 64 {
        return Err(ERR_INVALID_PARAMETER);
    }
    let n = p.iter().position(|&b| b == 0).unwrap_or(64);
    if n == 64 || p[n..].iter().any(|&b| b != 0) {
        return Err(ERR_PIN_POLICY_VIOLATION);
    }
    let pin = core::str::from_utf8(&p[..n]).map_err(|_| ERR_PIN_POLICY_VIOLATION)?;
    if pin.chars().count() < MIN_PIN_LENGTH {
        return Err(ERR_PIN_POLICY_VIOLATION);
    }
    Ok(&p[..n])
}

fn pin_hash(pin: &[u8]) -> [u8; 16] { sha256(&[pin])[..16].try_into().unwrap() }

fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0 }

impl Authenticator {
    fn key_agreement(&mut self, keys: &mut impl Keys) -> Result<&KeyAgreement, u8> {
        if self.key_agreement.is_none() {
            for _ in 0..4 {
                let seed = Zeroizing::new(keys.random().ok_or(ERR_OTHER)?);
                if let Some(k) = KeyAgreement::new(&seed) {
                    self.key_agreement = Some(k);
                    break;
                }
            }
        }
        self.key_agreement.as_ref().ok_or(ERR_OTHER)
    }

    fn get_info(&mut self, env: &mut Env<impl Keys, impl User, impl Store>) -> Vec<u8> {
        let pin_set = env.config().map(|c| c.pin_hash.is_some()).unwrap_or(false);
        let room = env.st.room();
        ok(map(vec![
            (int(1), Value::Array(vec![text("FIDO_2_0"), text("FIDO_2_1_PRE"), text("FIDO_2_1")])),
            (int(3), bytes(&AAGUID)),
            (
                int(4),
                map(vec![
                    (text("rk"), Value::Bool(true)),
                    (text("up"), Value::Bool(true)),
                    (text("plat"), Value::Bool(false)),
                    (text("clientPin"), Value::Bool(pin_set)),
                    (text("credMgmt"), Value::Bool(true)),
                    (text("pinUvAuthToken"), Value::Bool(true)),
                    (text("makeCredUvNotRqd"), Value::Bool(true)),
                ]),
            ),
            (int(5), int(crate::hid::MAX_MSG as i128)),
            (int(6), Value::Array(vec![int(2), int(1)])),
            (int(7), int(MAX_CREDENTIALS_IN_LIST as i128)),
            (int(8), int(ID_LEN as i128)),
            (int(9), Value::Array(vec![text("usb")])),
            (int(10), Value::Array(vec![map(vec![(text("alg"), int(ES256)), (text("type"), text("public-key"))])])),
            (int(13), int(MIN_PIN_LENGTH as i128)),
            (int(14), int(2)),
            (int(20), int(room as i128)),
        ]))
    }

    /// pinUvAuthParam over `msg` with the current token, for `permission` (and `rp_id`, which
    /// the token gets bound to if it isn't yet).
    fn check_token(
        &mut self,
        proto: Protocol,
        msg: &[u8],
        param: &[u8],
        permission: u8,
        rp_id: Option<&str>,
        now: u64,
    ) -> Result<(), u8> {
        let t = self.token.as_mut().ok_or(ERR_PIN_AUTH_INVALID)?;
        if now > t.issued + TOKEN_LIFETIME_MS {
            self.token = None;
            return Err(ERR_PIN_AUTH_INVALID);
        }
        if !proto.verify(&t.value[..], msg, param) || t.permissions & permission == 0 {
            return Err(ERR_PIN_AUTH_INVALID);
        }
        match (rp_id, &t.rp_id) {
            (Some(r), Some(bound)) if r != bound => return Err(ERR_PIN_AUTH_INVALID),
            (Some(r), None) => t.rp_id = Some(r.to_string()),
            _ => {}
        }
        Ok(())
    }

    /// The pinUvAuthParam rules shared by makeCredential and getAssertion: `Ok(true)` when the
    /// user is verified.
    fn uv_for(
        &mut self,
        param: Option<&Value>,
        proto: Option<&Value>,
        cdh: &[u8; 32],
        permission: u8,
        rp_id: &str,
        env: &mut Env<impl Keys, impl User, impl Store>,
    ) -> Result<bool, u8> {
        let Some(param) = param else { return Ok(false) };
        let param = param.as_bytes().ok_or(ERR_INVALID_CBOR)?;
        let pin_set = env.config()?.pin_hash.is_some();
        if param.is_empty() {
            // "touch to choose this authenticator"
            presence(env.user)?;
            return Err(if pin_set { ERR_PIN_INVALID } else { ERR_PIN_NOT_SET });
        }
        let proto = Protocol::from_value(proto)?;
        let now = env.user.now_ms();
        self.check_token(proto, cdh, param, permission, Some(rp_id), now)?;
        Ok(true)
    }

    fn make_credential(&mut self, p: &Value, env: &mut Env<impl Keys, impl User, impl Store>) -> Result<Vec<u8>, u8> {
        let cdh = hash32(p.get_int(1))?;
        let rp = p.get_int(2).ok_or(ERR_MISSING_PARAMETER)?;
        let rp_id = rp.get_text("id").ok_or(ERR_MISSING_PARAMETER)?.as_text().ok_or(ERR_INVALID_CBOR)?;
        let u = p.get_int(3).ok_or(ERR_MISSING_PARAMETER)?;
        let user_id = u.get_text("id").ok_or(ERR_MISSING_PARAMETER)?.as_bytes().ok_or(ERR_INVALID_CBOR)?;
        let user_name = opt_text(u.get_text("name"))?;
        let display_name = opt_text(u.get_text("displayName"))?;
        let algs = p.get_int(4).ok_or(ERR_MISSING_PARAMETER)?.as_array().ok_or(ERR_INVALID_CBOR)?;
        let mut es256 = false;
        for a in algs {
            let alg = a.get_text("alg").and_then(Value::as_int).ok_or(ERR_INVALID_CBOR)?;
            let ty = a.get_text("type").and_then(Value::as_text).ok_or(ERR_INVALID_CBOR)?;
            es256 |= alg == ES256 && ty == "public-key";
        }
        let exclude = descriptor_ids(p.get_int(5))?;
        let (uv_opt, up, rk) = options(p.get_int(7))?;
        let uv = self.uv_for(p.get_int(8), p.get_int(9), &cdh, PERM_MC, rp_id, env)?;
        if !es256 {
            return Err(ERR_UNSUPPORTED_ALGORITHM);
        }
        if uv_opt {
            // no built-in user verification: the platform must use the PIN
            return Err(ERR_UNSUPPORTED_OPTION);
        }
        if up == Some(false) {
            return Err(ERR_INVALID_OPTION);
        }
        if user_id.len() > store::MAX_USER_ID {
            return Err(ERR_INVALID_LENGTH);
        }
        let config = env.config()?;
        // makeCredUvNotRqd: only discoverable credentials need the PIN, once there is one
        if rk && config.pin_hash.is_some() && !uv {
            return Err(ERR_PUAT_REQUIRED);
        }
        let rp_hash = sha256(&[rp_id.as_bytes()]);
        for id in exclude {
            if env.check_id(&rp_hash, id, config.generation).is_some() {
                presence(env.user)?;
                return Err(ERR_CREDENTIAL_EXCLUDED);
            }
        }
        // the record this one replaces (same site, same user), or room for a new one
        let creds = if rk { env.credentials()? } else { Vec::new() };
        let replaces = creds.iter().find(|(_, c)| c.rp_hash == rp_hash && c.user_id == user_id).map(|(i, _)| *i);
        if rk && replaces.is_none() && env.st.room() == 0 {
            return Err(ERR_KEY_STORE_FULL);
        }
        presence(env.user)?;

        let nonce = env.keys.random().ok_or(ERR_OTHER)?;
        let (input, id) = env.credential_id(&rp_hash, &nonce, config.generation).ok_or(ERR_OTHER)?;
        let public = env.keys.public(&input).ok_or(ERR_OTHER)?;
        if rk {
            let record = Credential {
                nonce,
                rp_hash,
                created: creds.iter().map(|(_, c)| c.created).max().map_or(1, |m| m.wrapping_add(1)),
                rp_id: store::truncate(rp_id, store::MAX_RP_ID),
                user_id: user_id.to_vec(),
                user_name: user_name.map(|n| store::truncate(n, store::MAX_NAME)),
                display_name: display_name.map(|n| store::truncate(n, store::MAX_NAME)),
            };
            let slot = replaces.unwrap_or_else(|| (1..=u16::MAX).find(|i| !creds.iter().any(|(j, _)| j == i)).unwrap());
            env.st.write(slot, &record.encode()).map_err(|e| match e {
                StoreError::Full => ERR_KEY_STORE_FULL,
                StoreError::Failed => ERR_OTHER,
            })?;
        }

        let mut auth = Vec::with_capacity(37 + 16 + 2 + ID_LEN + 77);
        auth.extend_from_slice(&rp_hash);
        auth.push(FLAG_UP | FLAG_AT | if uv { FLAG_UV } else { 0 } | self.backup);
        auth.extend_from_slice(&0u32.to_be_bytes());
        auth.extend_from_slice(&AAGUID);
        auth.extend_from_slice(&(ID_LEN as u16).to_be_bytes());
        auth.extend_from_slice(&id);
        auth.extend_from_slice(&cbor::to_vec(&cose_key(&public)));

        let sig = env.keys.sign(&input, &sha256(&[&auth, &cdh])).ok_or(ERR_OTHER)?;
        Ok(ok(Value::Map(vec![
            (int(1), text("packed")),
            (int(2), Value::Bytes(auth)),
            (int(3), map(vec![(text("alg"), int(ES256)), (text("sig"), Value::Bytes(der_signature(&sig)))])),
        ])))
    }

    fn get_assertion(&mut self, p: &Value, env: &mut Env<impl Keys, impl User, impl Store>) -> Result<Vec<u8>, u8> {
        let rp_id = p.get_int(1).ok_or(ERR_MISSING_PARAMETER)?.as_text().ok_or(ERR_INVALID_CBOR)?;
        let cdh = hash32(p.get_int(2))?;
        let allow = descriptor_ids(p.get_int(3))?;
        let (uv_opt, up, rk) = options(p.get_int(5))?;
        let uv = self.uv_for(p.get_int(6), p.get_int(7), &cdh, PERM_GA, rp_id, env)?;
        if rk || uv_opt {
            return Err(ERR_UNSUPPORTED_OPTION);
        }
        let generation = env.config()?.generation;
        let rp_hash = sha256(&[rp_id.as_bytes()]);
        let mut found: Vec<Found> = Vec::new();
        if !allow.is_empty() {
            if let Some((id, input)) = allow.iter().find_map(|id| env.check_id(&rp_hash, id, generation).map(|i| (*id, i))) {
                found.push(Found { input, id: id.to_vec(), record: None });
            }
        } else {
            let mut creds: Vec<(u16, Credential)> =
                env.credentials()?.into_iter().filter(|(_, c)| c.rp_hash == rp_hash).collect();
            creds.sort_by(|a, b| b.1.created.cmp(&a.1.created));
            for (rid, c) in creds {
                if let Some((input, id)) = env.credential_id(&rp_hash, &c.nonce, generation) {
                    found.push(Found { input, id, record: Some((rid, c)) });
                }
            }
        }
        if found.is_empty() {
            return Err(ERR_NO_CREDENTIALS);
        }
        let up = up.unwrap_or(true);
        if up {
            presence(env.user)?;
        }
        let flags = if up { FLAG_UP } else { 0 } | if uv { FLAG_UV } else { 0 } | self.backup;
        let total = found.len();
        let first = found.remove(0);
        let resp = assertion(env.keys, &rp_hash, &cdh, flags, &first, uv, (total > 1).then_some(total))?;
        if total > 1 {
            self.next = Some(Next {
                rp_hash,
                cdh,
                flags,
                rest: found.into_iter().filter_map(|f| f.record).collect(),
                at: env.user.now_ms(),
            });
        }
        Ok(resp)
    }

    fn get_next_assertion(&mut self, env: &mut Env<impl Keys, impl User, impl Store>) -> Result<Vec<u8>, u8> {
        let now = env.user.now_ms();
        let Some(n) = self.next.as_mut().filter(|n| now <= n.at + NEXT_TIMEOUT_MS && !n.rest.is_empty()) else {
            self.next = None;
            return Err(ERR_NOT_ALLOWED);
        };
        let (rid, c) = n.rest.remove(0);
        n.at = now;
        let (rp_hash, cdh, flags) = (n.rp_hash, n.cdh, n.flags);
        let generation = env.config()?.generation;
        let (input, id) = env.credential_id(&rp_hash, &c.nonce, generation).ok_or(ERR_OTHER)?;
        let f = Found { input, id, record: Some((rid, c)) };
        assertion(env.keys, &rp_hash, &cdh, flags, &f, flags & FLAG_UV != 0, None)
    }

    fn client_pin(&mut self, p: &Value, env: &mut Env<impl Keys, impl User, impl Store>) -> Result<Vec<u8>, u8> {
        let sub = p.get_int(2).ok_or(ERR_MISSING_PARAMETER)?.as_int().ok_or(ERR_INVALID_CBOR)?;
        match sub {
            // getPINRetries
            1 => {
                let c = env.config()?;
                Ok(ok(Value::Map(vec![(int(3), int(c.retries as i128)), (int(4), Value::Bool(false))])))
            }
            // getKeyAgreement
            2 => {
                Protocol::from_value(p.get_int(1))?;
                let ka = self.key_agreement(env.keys)?;
                Ok(ok(Value::Map(vec![(int(1), ka.cose())])))
            }
            3 => self.set_pin(p, env),
            4 => self.change_pin(p, env),
            // getPinToken (mc and ga), getPinUvAuthTokenUsingPinWithPermissions
            5 | 9 => self.pin_token(p, sub == 9, env),
            _ => Err(ERR_INVALID_SUBCOMMAND),
        }
    }

    fn set_pin(&mut self, p: &Value, env: &mut Env<impl Keys, impl User, impl Store>) -> Result<Vec<u8>, u8> {
        let proto = Protocol::from_value(p.get_int(1))?;
        let peer = p.get_int(3).ok_or(ERR_MISSING_PARAMETER)?;
        let param = p.get_int(4).ok_or(ERR_MISSING_PARAMETER)?.as_bytes().ok_or(ERR_INVALID_CBOR)?;
        let new_enc = p.get_int(5).ok_or(ERR_MISSING_PARAMETER)?.as_bytes().ok_or(ERR_INVALID_CBOR)?;
        let mut config = env.config()?;
        if config.pin_hash.is_some() {
            return Err(ERR_NOT_ALLOWED);
        }
        let shared = proto.shared(self.key_agreement(env.keys)?, peer)?;
        if !proto.verify_shared(&shared, new_enc, param) {
            return Err(ERR_PIN_AUTH_INVALID);
        }
        let padded = proto.decrypt(&shared, new_enc)?;
        let pin = padded_pin(&padded)?;
        config.pin_hash = Some(pin_hash(pin));
        config.retries = MAX_PIN_RETRIES;
        env.save_config(&config)?;
        self.token = None;
        Ok(reply(OK))
    }

    /// Checks `pinHashEnc` against the stored PIN. The retry counter goes down on the device
    /// before the comparison, so cutting power can't buy extra tries.
    fn check_pin(
        &mut self,
        proto: Protocol,
        shared: &crate::pin::Shared,
        hash_enc: &[u8],
        env: &mut Env<impl Keys, impl User, impl Store>,
    ) -> Result<Config, u8> {
        let mut config = env.config()?;
        let Some(stored) = config.pin_hash else { return Err(ERR_PIN_NOT_SET) };
        if config.retries == 0 {
            return Err(ERR_PIN_BLOCKED);
        }
        if self.failures >= MAX_CONSECUTIVE_FAILURES {
            return Err(ERR_PIN_AUTH_BLOCKED);
        }
        config.retries -= 1;
        env.save_config(&config)?;
        let given = proto.decrypt(shared, hash_enc)?;
        if given.len() != 16 || !ct_eq(&given, &stored) {
            // a new key agreement for the next try (CTAP)
            self.key_agreement = None;
            self.failures += 1;
            if config.retries == 0 {
                return Err(ERR_PIN_BLOCKED);
            }
            if self.failures >= MAX_CONSECUTIVE_FAILURES {
                return Err(ERR_PIN_AUTH_BLOCKED);
            }
            return Err(ERR_PIN_INVALID);
        }
        self.failures = 0;
        config.retries = MAX_PIN_RETRIES;
        env.save_config(&config)?;
        Ok(config)
    }

    fn change_pin(&mut self, p: &Value, env: &mut Env<impl Keys, impl User, impl Store>) -> Result<Vec<u8>, u8> {
        let proto = Protocol::from_value(p.get_int(1))?;
        let peer = p.get_int(3).ok_or(ERR_MISSING_PARAMETER)?;
        let param = p.get_int(4).ok_or(ERR_MISSING_PARAMETER)?.as_bytes().ok_or(ERR_INVALID_CBOR)?;
        let new_enc = p.get_int(5).ok_or(ERR_MISSING_PARAMETER)?.as_bytes().ok_or(ERR_INVALID_CBOR)?;
        let hash_enc = p.get_int(6).ok_or(ERR_MISSING_PARAMETER)?.as_bytes().ok_or(ERR_INVALID_CBOR)?;
        let c = env.config()?;
        if c.pin_hash.is_none() {
            return Err(ERR_PIN_NOT_SET);
        }
        if c.retries == 0 {
            return Err(ERR_PIN_BLOCKED);
        }
        let shared = proto.shared(self.key_agreement(env.keys)?, peer)?;
        if !proto.verify_shared(&shared, &[new_enc, hash_enc].concat(), param) {
            return Err(ERR_PIN_AUTH_INVALID);
        }
        let mut config = self.check_pin(proto, &shared, hash_enc, env)?;
        let padded = proto.decrypt(&shared, new_enc)?;
        let pin = padded_pin(&padded)?;
        config.pin_hash = Some(pin_hash(pin));
        env.save_config(&config)?;
        self.token = None;
        Ok(reply(OK))
    }

    fn pin_token(&mut self, p: &Value, with_permissions: bool, env: &mut Env<impl Keys, impl User, impl Store>) -> Result<Vec<u8>, u8> {
        let proto = Protocol::from_value(p.get_int(1))?;
        let peer = p.get_int(3).ok_or(ERR_MISSING_PARAMETER)?;
        let hash_enc = p.get_int(6).ok_or(ERR_MISSING_PARAMETER)?.as_bytes().ok_or(ERR_INVALID_CBOR)?;
        let (permissions, rp_id) = if with_permissions {
            let perms = p.get_int(9).ok_or(ERR_MISSING_PARAMETER)?.as_int().ok_or(ERR_INVALID_CBOR)?;
            let rp_id = opt_text(p.get_int(10))?;
            if perms <= 0 || perms > 0xff {
                return Err(ERR_INVALID_PARAMETER);
            }
            let perms = perms as u8;
            if perms & !(PERM_MC | PERM_GA | PERM_CM) != 0 {
                return Err(ERR_UNAUTHORIZED_PERMISSION);
            }
            if perms & (PERM_MC | PERM_GA) != 0 && rp_id.is_none() {
                return Err(ERR_MISSING_PARAMETER);
            }
            (perms, rp_id.map(str::to_string))
        } else {
            (PERM_MC | PERM_GA, None)
        };
        let shared = proto.shared(self.key_agreement(env.keys)?, peer)?;
        self.check_pin(proto, &shared, hash_enc, env)?;
        let mut value = Zeroizing::new([0u8; 32]);
        value.copy_from_slice(&env.keys.random().ok_or(ERR_OTHER)?);
        let iv: [u8; 16] = env.keys.random().ok_or(ERR_OTHER)?[..16].try_into().unwrap();
        let enc = proto.encrypt(&shared, &value[..], &iv);
        self.token = Some(Token { value, permissions, rp_id, issued: env.user.now_ms() });
        Ok(ok(Value::Map(vec![(int(2), Value::Bytes(enc))])))
    }

    fn credential_management(&mut self, p: &Value, env: &mut Env<impl Keys, impl User, impl Store>) -> Result<Vec<u8>, u8> {
        let sub = p.get_int(1).ok_or(ERR_MISSING_PARAMETER)?.as_int().ok_or(ERR_INVALID_CBOR)?;
        let sub_params = p.get_int(2);
        let now = env.user.now_ms();
        // the "next" commands continue an enumeration without a new token
        if sub == 3 || sub == 5 {
            return self.enumerate_next(sub, now, env);
        }
        if !matches!(sub, 1 | 2 | 4 | 6 | 7) {
            return Err(ERR_INVALID_SUBCOMMAND);
        }
        let proto = Protocol::from_value(p.get_int(3))?;
        let param = p.get_int(4).ok_or(ERR_PUAT_REQUIRED)?.as_bytes().ok_or(ERR_INVALID_CBOR)?;
        let mut msg = vec![sub as u8];
        if let Some(sp) = sub_params {
            msg.extend(cbor::to_vec(sp));
        }
        self.check_token(proto, &msg, param, PERM_CM, None, now)?;
        let bound = self.token.as_ref().and_then(|t| t.rp_id.clone());
        let bound_hash = bound.as_ref().map(|r| sha256(&[r.as_bytes()]));
        let creds = env.credentials()?;
        match sub {
            // getCredsMetadata
            1 | 2 if bound.is_some() => Err(ERR_PIN_AUTH_INVALID),
            1 => Ok(ok(Value::Map(vec![(int(1), int(creds.len() as i128)), (int(2), int(env.st.room() as i128))]))),
            // enumerateRPsBegin
            2 => {
                let mut rps: Vec<(String, [u8; 32])> = Vec::new();
                for (_, c) in &creds {
                    if !rps.iter().any(|(_, h)| *h == c.rp_hash) {
                        rps.push((c.rp_id.clone(), c.rp_hash));
                    }
                }
                if rps.is_empty() {
                    return Err(ERR_NO_CREDENTIALS);
                }
                let total = rps.len();
                let (rp, hash) = rps.remove(0);
                self.enumeration = Some(Enumeration::Rps(rps, now));
                Ok(ok(rp_entry(&rp, &hash, Some(total))))
            }
            // enumerateCredentialsBegin
            4 => {
                let rp_hash = hash32(sub_params.and_then(|s| s.get_int(1)))?;
                if bound_hash.is_some_and(|b| b != rp_hash) {
                    return Err(ERR_PIN_AUTH_INVALID);
                }
                let mut list: Vec<(u16, Credential)> = creds.into_iter().filter(|(_, c)| c.rp_hash == rp_hash).collect();
                if list.is_empty() {
                    return Err(ERR_NO_CREDENTIALS);
                }
                list.sort_by(|a, b| b.1.created.cmp(&a.1.created));
                let total = list.len();
                let (_, first) = list.remove(0);
                self.enumeration = Some(Enumeration::Credentials(list, now));
                credential_entry(env, &first, Some(total))
            }
            // deleteCredential, updateUserInformation
            _ => {
                let sp = sub_params.ok_or(ERR_MISSING_PARAMETER)?;
                let id = sp.get_int(2).ok_or(ERR_MISSING_PARAMETER)?.get_text("id").and_then(Value::as_bytes).ok_or(ERR_INVALID_CBOR)?;
                let generation = env.config()?.generation;
                let mut hit = None;
                for (rid, c) in creds {
                    if id.len() == ID_LEN && id[1..33] == c.nonce && env.check_id(&c.rp_hash, id, generation).is_some() {
                        hit = Some((rid, c));
                        break;
                    }
                }
                let (rid, mut c) = hit.ok_or(ERR_NO_CREDENTIALS)?;
                if bound_hash.is_some_and(|b| b != c.rp_hash) {
                    return Err(ERR_PIN_AUTH_INVALID);
                }
                if sub == 6 {
                    env.st.delete(rid).map_err(|_| ERR_OTHER)?;
                    return Ok(reply(OK));
                }
                let u = sp.get_int(3).ok_or(ERR_MISSING_PARAMETER)?;
                let uid = u.get_text("id").and_then(Value::as_bytes).ok_or(ERR_MISSING_PARAMETER)?;
                if uid != c.user_id {
                    return Err(ERR_INVALID_PARAMETER);
                }
                c.user_name = opt_text(u.get_text("name"))?.map(|n| store::truncate(n, store::MAX_NAME));
                c.display_name = opt_text(u.get_text("displayName"))?.map(|n| store::truncate(n, store::MAX_NAME));
                env.st.write(rid, &c.encode()).map_err(|_| ERR_OTHER)?;
                Ok(reply(OK))
            }
        }
    }

    fn enumerate_next(&mut self, sub: i128, now: u64, env: &mut Env<impl Keys, impl User, impl Store>) -> Result<Vec<u8>, u8> {
        match (sub, self.enumeration.as_mut()) {
            (3, Some(Enumeration::Rps(rest, at))) if now <= *at + NEXT_TIMEOUT_MS && !rest.is_empty() => {
                *at = now;
                let (rp, hash) = rest.remove(0);
                Ok(ok(rp_entry(&rp, &hash, None)))
            }
            (5, Some(Enumeration::Credentials(rest, at))) if now <= *at + NEXT_TIMEOUT_MS && !rest.is_empty() => {
                *at = now;
                let (_, c) = rest.remove(0);
                credential_entry(env, &c, None)
            }
            _ => {
                self.enumeration = None;
                Err(ERR_NOT_ALLOWED)
            }
        }
    }

    fn reset(&mut self, env: &mut Env<impl Keys, impl User, impl Store>) -> Result<Vec<u8>, u8> {
        if env.user.now_ms() > RESET_WINDOW_MS {
            return Err(ERR_NOT_ALLOWED);
        }
        presence(env.user)?;
        let config = env.config()?;
        for id in env.st.list().map_err(|_| ERR_OTHER)? {
            if id != CONFIG_ID {
                env.st.delete(id).map_err(|_| ERR_OTHER)?;
            }
        }
        env.save_config(&Config { generation: config.generation.wrapping_add(1), ..Config::default() })?;
        *self = Authenticator::new();
        Ok(reply(OK))
    }
}

fn user_entity(c: &Credential, identifying: bool) -> Value {
    let mut m = vec![(text("id"), bytes(&c.user_id))];
    if identifying {
        if let Some(n) = &c.user_name {
            m.push((text("name"), text(n)));
        }
        if let Some(d) = &c.display_name {
            m.push((text("displayName"), text(d)));
        }
    }
    map(m)
}

fn assertion(
    keys: &mut impl Keys,
    rp_hash: &[u8; 32],
    cdh: &[u8; 32],
    flags: u8,
    f: &Found,
    uv: bool,
    total: Option<usize>,
) -> Result<Vec<u8>, u8> {
    let mut auth = Vec::with_capacity(37);
    auth.extend_from_slice(rp_hash);
    auth.push(flags);
    auth.extend_from_slice(&0u32.to_be_bytes());
    let sig = keys.sign(&f.input, &sha256(&[&auth, cdh])).ok_or(ERR_OTHER)?;
    let mut m = vec![
        (int(1), descriptor(&f.id)),
        (int(2), Value::Bytes(auth)),
        (int(3), Value::Bytes(der_signature(&sig))),
    ];
    if let Some((_, c)) = &f.record {
        // names only to a verified user (CTAP: user-identifiable information)
        m.push((int(4), user_entity(c, uv)));
    }
    if let Some(n) = total {
        m.push((int(5), int(n as i128)));
    }
    Ok(ok(Value::Map(m)))
}

fn rp_entry(rp_id: &str, hash: &[u8; 32], total: Option<usize>) -> Value {
    let mut m = vec![(int(3), map(vec![(text("id"), text(rp_id))])), (int(4), bytes(hash))];
    if let Some(n) = total {
        m.push((int(5), int(n as i128)));
    }
    Value::Map(m)
}

fn credential_entry(env: &mut Env<impl Keys, impl User, impl Store>, c: &Credential, total: Option<usize>) -> Result<Vec<u8>, u8> {
    let generation = env.config()?.generation;
    let (input, id) = env.credential_id(&c.rp_hash, &c.nonce, generation).ok_or(ERR_OTHER)?;
    let public = env.keys.public(&input).ok_or(ERR_OTHER)?;
    let mut m = vec![(int(6), user_entity(c, true)), (int(7), descriptor(&id)), (int(8), cose_key(&public))];
    if let Some(n) = total {
        m.push((int(9), int(n as i128)));
    }
    m.push((int(10), int(1))); // credProtect: userVerificationOptional
    Ok(ok(Value::Map(m)))
}

#[cfg(test)]
mod tests;
