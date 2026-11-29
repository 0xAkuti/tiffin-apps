//! CTAP2 authenticator (FIDO_2_0): non-discoverable ES256 credentials, user presence, no PIN.
//!
//! Nothing is stored. A credential id carries a random nonce; the credential's P-256 key is
//! the app's key-service key for purpose `fido` and input `SHA-256(rpIdHash || nonce)`, so it
//! exists only on this device, for this app, for this relying party. The id ends in a tag
//! (`SHA-256("tiffin.fido.id.v1\0" || public key)[..16]`) so the device recognises its own ids
//! without a stored list: only the key service can produce the public key of a nonce.
//!
//! Attestation: `packed` self attestation (signed with the credential key), so no device-wide
//! key links a user's accounts. The signature counter is always 0 (no storage; WebAuthn
//! treats 0 as "no counter").

use sha2::{Digest, Sha256};

use crate::cbor::{self, Value, bytes, int, text};

/// This authenticator model (random, Tiffin FIDO app v1).
pub const AAGUID: [u8; 16] =
    [0xab, 0xab, 0x1c, 0x57, 0xc0, 0x60, 0x44, 0x4c, 0x93, 0x56, 0xe6, 0xd1, 0x6b, 0xe6, 0x96, 0x6c];

pub const CMD_MAKE_CREDENTIAL: u8 = 0x01;
pub const CMD_GET_ASSERTION: u8 = 0x02;
pub const CMD_GET_INFO: u8 = 0x04;
pub const CMD_CLIENT_PIN: u8 = 0x06;
pub const CMD_RESET: u8 = 0x07;
pub const CMD_GET_NEXT_ASSERTION: u8 = 0x08;
pub const CMD_SELECTION: u8 = 0x0b;

pub const OK: u8 = 0x00;
pub const ERR_INVALID_COMMAND: u8 = 0x01;
pub const ERR_INVALID_PARAMETER: u8 = 0x02;
pub const ERR_INVALID_CBOR: u8 = 0x12;
pub const ERR_MISSING_PARAMETER: u8 = 0x14;
pub const ERR_CREDENTIAL_EXCLUDED: u8 = 0x19;
pub const ERR_UNSUPPORTED_ALGORITHM: u8 = 0x26;
pub const ERR_OPERATION_DENIED: u8 = 0x27;
pub const ERR_UNSUPPORTED_OPTION: u8 = 0x2b;
pub const ERR_INVALID_OPTION: u8 = 0x2c;
pub const ERR_KEEPALIVE_CANCEL: u8 = 0x2d;
pub const ERR_NO_CREDENTIALS: u8 = 0x2e;
pub const ERR_USER_ACTION_TIMEOUT: u8 = 0x2f;
pub const ERR_NOT_ALLOWED: u8 = 0x30;
pub const ERR_PIN_NOT_SET: u8 = 0x35;
pub const ERR_OTHER: u8 = 0x7f;

/// COSE algorithm ES256.
const ES256: i128 = -7;
const PURPOSE_TAG: &[u8] = b"tiffin.fido.id.v1\0";
const ID_VERSION: u8 = 1;
/// version, nonce, tag
pub const ID_LEN: usize = 1 + 32 + 16;

const FLAG_UP: u8 = 0x01;
const FLAG_AT: u8 = 0x40;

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

/// The user, as the app sees it: waits for a press (sending keepalives, watching for CANCEL).
pub trait User {
    fn presence(&mut self) -> Up;
}

fn up_error(u: Up) -> u8 {
    match u {
        Up::Yes => OK,
        Up::Timeout => ERR_USER_ACTION_TIMEOUT,
        Up::Cancelled => ERR_KEEPALIVE_CANCEL,
        Up::Denied => ERR_OPERATION_DENIED,
    }
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

/// The key-service input for a credential nonce at a relying party.
fn key_input(rp_hash: &[u8; 32], nonce: &[u8; 32]) -> [u8; 32] { sha256(&[rp_hash, nonce]) }

fn tag(public: &[u8; 64]) -> [u8; 16] { sha256(&[PURPOSE_TAG, public])[..16].try_into().unwrap() }

/// The key-service input of `id` if it is one of this device's credentials for `rp_hash`.
fn check_id(keys: &mut impl Keys, rp_hash: &[u8; 32], id: &[u8]) -> Option<[u8; 32]> {
    if id.len() != ID_LEN || id[0] != ID_VERSION {
        return None;
    }
    let input = key_input(rp_hash, id[1..33].try_into().unwrap());
    let public = keys.public(&input)?;
    // not secret: the tag is public once the id is
    if tag(&public)[..] != id[33..] {
        return None;
    }
    Some(input)
}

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

fn cose_key(public: &[u8; 64]) -> Vec<u8> {
    cbor::to_vec(&Value::Map(vec![
        (int(1), int(2)),      // kty: EC2
        (int(3), int(ES256)),  // alg
        (int(-1), int(1)),     // crv: P-256
        (int(-2), bytes(&public[..32])),
        (int(-3), bytes(&public[32..])),
    ]))
}

fn reply(status: u8) -> Vec<u8> { vec![status] }

fn ok(v: Value) -> Vec<u8> {
    let mut out = vec![OK];
    cbor::encode(&v, &mut out);
    out
}

/// Handles one CTAP2 request (command byte + CBOR); returns status byte + CBOR.
pub fn handle(req: &[u8], keys: &mut impl Keys, user: &mut impl User) -> Vec<u8> {
    let Some((&cmd, body)) = req.split_first() else { return reply(ERR_INVALID_COMMAND) };
    let params = || -> Result<Value, u8> {
        let v = cbor::decode(body).map_err(|_| ERR_INVALID_CBOR)?;
        if v.as_map().is_none() {
            return Err(ERR_INVALID_CBOR);
        }
        Ok(v)
    };
    let result = match cmd {
        CMD_GET_INFO => Ok(get_info()),
        CMD_MAKE_CREDENTIAL => params().and_then(|p| make_credential(&p, keys, user)),
        CMD_GET_ASSERTION => params().and_then(|p| get_assertion(&p, keys, user)),
        CMD_SELECTION => match user.presence() {
            Up::Yes => Ok(reply(OK)),
            u => Err(up_error(u)),
        },
        // nothing is stored, so there is nothing to reset or to page through
        CMD_RESET | CMD_GET_NEXT_ASSERTION => Err(ERR_NOT_ALLOWED),
        CMD_CLIENT_PIN => Err(ERR_INVALID_COMMAND),
        _ => Err(ERR_INVALID_COMMAND),
    };
    result.unwrap_or_else(reply)
}

pub fn get_info() -> Vec<u8> {
    ok(Value::Map(vec![
        (int(1), Value::Array(vec![text("FIDO_2_0")])),
        (int(3), bytes(&AAGUID)),
        (
            int(4),
            Value::Map(vec![
                (text("rk"), Value::Bool(false)),
                (text("up"), Value::Bool(true)),
                (text("plat"), Value::Bool(false)),
            ]),
        ),
        (int(5), int(crate::hid::MAX_MSG as i128)),
    ]))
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

/// pinUvAuthParam: an empty one asks "touch to choose this authenticator" (then PIN_NOT_SET);
/// any other means the platform thinks there is a PIN.
fn pin_auth(p: Option<&Value>, user: &mut impl User) -> Result<(), u8> {
    let Some(v) = p else { return Ok(()) };
    let b = v.as_bytes().ok_or(ERR_INVALID_CBOR)?;
    if b.is_empty() {
        match user.presence() {
            Up::Yes => {}
            u => return Err(up_error(u)),
        }
    }
    Err(ERR_PIN_NOT_SET)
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

fn make_credential(p: &Value, keys: &mut impl Keys, user: &mut impl User) -> Result<Vec<u8>, u8> {
    let cdh = hash32(p.get_int(1))?;
    let rp = p.get_int(2).ok_or(ERR_MISSING_PARAMETER)?;
    let rp_id = rp.get_text("id").ok_or(ERR_MISSING_PARAMETER)?.as_text().ok_or(ERR_INVALID_CBOR)?;
    let u = p.get_int(3).ok_or(ERR_MISSING_PARAMETER)?;
    u.get_text("id").ok_or(ERR_MISSING_PARAMETER)?.as_bytes().ok_or(ERR_INVALID_CBOR)?;
    let algs = p.get_int(4).ok_or(ERR_MISSING_PARAMETER)?.as_array().ok_or(ERR_INVALID_CBOR)?;
    let mut es256 = false;
    for a in algs {
        let alg = a.get_text("alg").and_then(Value::as_int).ok_or(ERR_INVALID_CBOR)?;
        let ty = a.get_text("type").and_then(Value::as_text).ok_or(ERR_INVALID_CBOR)?;
        es256 |= alg == ES256 && ty == "public-key";
    }
    let exclude = descriptor_ids(p.get_int(5))?;
    let (uv, up, rk) = options(p.get_int(7))?;
    pin_auth(p.get_int(8), user)?;
    if !es256 {
        return Err(ERR_UNSUPPORTED_ALGORITHM);
    }
    if rk || uv {
        return Err(ERR_UNSUPPORTED_OPTION);
    }
    if up == Some(false) {
        return Err(ERR_INVALID_OPTION);
    }
    let rp_hash = sha256(&[rp_id.as_bytes()]);
    for id in exclude {
        if check_id(keys, &rp_hash, id).is_some() {
            return match user.presence() {
                Up::Yes => Err(ERR_CREDENTIAL_EXCLUDED),
                u => Err(up_error(u)),
            };
        }
    }
    match user.presence() {
        Up::Yes => {}
        u => return Err(up_error(u)),
    }

    let nonce = keys.random().ok_or(ERR_OTHER)?;
    let input = key_input(&rp_hash, &nonce);
    let public = keys.public(&input).ok_or(ERR_OTHER)?;
    let mut id = Vec::with_capacity(ID_LEN);
    id.push(ID_VERSION);
    id.extend_from_slice(&nonce);
    id.extend_from_slice(&tag(&public));

    let mut auth = Vec::with_capacity(37 + 16 + 2 + ID_LEN + 77);
    auth.extend_from_slice(&rp_hash);
    auth.push(FLAG_UP | FLAG_AT);
    auth.extend_from_slice(&0u32.to_be_bytes());
    auth.extend_from_slice(&AAGUID);
    auth.extend_from_slice(&(ID_LEN as u16).to_be_bytes());
    auth.extend_from_slice(&id);
    auth.extend_from_slice(&cose_key(&public));

    let sig = keys.sign(&input, &sha256(&[&auth, &cdh])).ok_or(ERR_OTHER)?;
    Ok(ok(Value::Map(vec![
        (int(1), text("packed")),
        (int(2), Value::Bytes(auth)),
        (int(3), Value::Map(vec![(text("alg"), int(ES256)), (text("sig"), Value::Bytes(der_signature(&sig)))])),
    ])))
}

fn get_assertion(p: &Value, keys: &mut impl Keys, user: &mut impl User) -> Result<Vec<u8>, u8> {
    let rp_id = p.get_int(1).ok_or(ERR_MISSING_PARAMETER)?.as_text().ok_or(ERR_INVALID_CBOR)?;
    let cdh = hash32(p.get_int(2))?;
    let allow = descriptor_ids(p.get_int(3))?;
    let (uv, up, rk) = options(p.get_int(5))?;
    pin_auth(p.get_int(6), user)?;
    if rk {
        return Err(ERR_INVALID_OPTION);
    }
    if uv {
        return Err(ERR_UNSUPPORTED_OPTION);
    }
    let rp_hash = sha256(&[rp_id.as_bytes()]);
    // no discoverable credentials: only an allow list can name one
    let Some((id, input)) = allow.iter().find_map(|id| check_id(keys, &rp_hash, id).map(|i| (*id, i))) else {
        return Err(ERR_NO_CREDENTIALS);
    };
    let up = up.unwrap_or(true);
    if up {
        match user.presence() {
            Up::Yes => {}
            u => return Err(up_error(u)),
        }
    }
    let mut auth = Vec::with_capacity(37);
    auth.extend_from_slice(&rp_hash);
    auth.push(if up { FLAG_UP } else { 0 });
    auth.extend_from_slice(&0u32.to_be_bytes());
    let sig = keys.sign(&input, &sha256(&[&auth, &cdh])).ok_or(ERR_OTHER)?;
    Ok(ok(Value::Map(vec![
        (int(1), Value::Map(vec![(text("id"), bytes(id)), (text("type"), text("public-key"))])),
        (int(2), Value::Bytes(auth)),
        (int(3), Value::Bytes(der_signature(&sig))),
    ])))
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{Signature, SigningKey, VerifyingKey};

    /// The key service, in software: keys from a fixed secret, like the device's derivation.
    struct SoftKeys {
        secret: [u8; 32],
        counter: u8,
    }

    impl SoftKeys {
        fn key(&self, input: &[u8; 32]) -> SigningKey {
            for ctr in 0..=255u8 {
                if let Ok(k) = SigningKey::from_slice(&sha256(&[&self.secret, input, &[ctr]])) {
                    return k;
                }
            }
            unreachable!()
        }
    }

    impl Keys for SoftKeys {
        fn random(&mut self) -> Option<[u8; 32]> {
            self.counter += 1;
            Some(sha256(&[b"nonce", &[self.counter]]))
        }
        fn public(&mut self, input: &[u8; 32]) -> Option<[u8; 64]> {
            Some(self.key(input).verifying_key().to_encoded_point(false).as_bytes()[1..].try_into().unwrap())
        }
        fn sign(&mut self, input: &[u8; 32], digest: &[u8; 32]) -> Option<[u8; 64]> {
            use p256::ecdsa::signature::hazmat::PrehashSigner;
            let s: Signature = self.key(input).sign_prehash(digest).ok()?;
            Some(s.to_bytes().into())
        }
    }

    struct Fixed(Vec<Up>, usize);
    impl User for Fixed {
        fn presence(&mut self) -> Up {
            self.1 += 1;
            self.0.get(self.1 - 1).copied().unwrap_or(Up::Timeout)
        }
    }

    fn keys() -> SoftKeys { SoftKeys { secret: [7; 32], counter: 0 } }

    fn make_req(rp: &str, exclude: &[&[u8]], extra: Vec<(Value, Value)>) -> Vec<u8> {
        let mut m = vec![
            (int(1), bytes(&[0x11; 32])),
            (int(2), Value::Map(vec![(text("id"), text(rp)), (text("name"), text("Example"))])),
            (int(3), Value::Map(vec![(text("id"), bytes(b"user-1")), (text("name"), text("ada"))])),
            (
                int(4),
                Value::Array(vec![
                    Value::Map(vec![(text("alg"), int(-8)), (text("type"), text("public-key"))]),
                    Value::Map(vec![(text("alg"), int(-7)), (text("type"), text("public-key"))]),
                ]),
            ),
        ];
        if !exclude.is_empty() {
            m.push((int(5), descriptors(exclude)));
        }
        m.extend(extra);
        [&[CMD_MAKE_CREDENTIAL][..], &cbor::to_vec(&Value::Map(m))].concat()
    }

    fn descriptors(ids: &[&[u8]]) -> Value {
        Value::Array(
            ids.iter().map(|id| Value::Map(vec![(text("id"), bytes(id)), (text("type"), text("public-key"))])).collect(),
        )
    }

    fn get_req(rp: &str, allow: &[&[u8]], extra: Vec<(Value, Value)>) -> Vec<u8> {
        let mut m = vec![(int(1), text(rp)), (int(2), bytes(&[0x22; 32]))];
        if !allow.is_empty() {
            m.push((int(3), descriptors(allow)));
        }
        m.extend(extra);
        [&[CMD_GET_ASSERTION][..], &cbor::to_vec(&Value::Map(m))].concat()
    }

    /// (credential id, COSE public key as a verifying key) from a makeCredential reply,
    /// checking the self attestation on the way.
    fn registered(resp: &[u8], rp: &str) -> (Vec<u8>, VerifyingKey) {
        assert_eq!(resp[0], OK, "status {:02x}", resp[0]);
        let v = cbor::decode(&resp[1..]).unwrap();
        assert_eq!(v.get_int(1).unwrap().as_text(), Some("packed"));
        let auth = v.get_int(2).unwrap().as_bytes().unwrap();
        assert_eq!(&auth[..32], &sha256(&[rp.as_bytes()]));
        assert_eq!(auth[32], FLAG_UP | FLAG_AT);
        assert_eq!(&auth[33..37], &[0; 4]);
        assert_eq!(&auth[37..53], &AAGUID);
        let n = u16::from_be_bytes([auth[53], auth[54]]) as usize;
        assert_eq!(n, ID_LEN);
        let id = auth[55..55 + n].to_vec();
        let cose = cbor::decode(&auth[55 + n..]).unwrap();
        assert_eq!(cose.get_int(3).unwrap().as_int(), Some(-7));
        let x = cose.get_int(-2).unwrap().as_bytes().unwrap();
        let y = cose.get_int(-3).unwrap().as_bytes().unwrap();
        let vk = VerifyingKey::from_sec1_bytes(&[&[4][..], x, y].concat()).unwrap();
        let st = v.get_int(3).unwrap();
        assert_eq!(st.get_text("alg").unwrap().as_int(), Some(-7));
        let sig = Signature::from_der(st.get_text("sig").unwrap().as_bytes().unwrap()).unwrap();
        vk.verify(&[auth, &[0x11; 32][..]].concat(), &sig).unwrap();
        (id, vk)
    }

    #[test]
    fn register_then_sign_in() {
        let mut k = keys();
        let resp = handle(&make_req("example.com", &[], vec![]), &mut k, &mut Fixed(vec![Up::Yes], 0));
        let (id, vk) = registered(&resp, "example.com");

        let resp = handle(&get_req("example.com", &[b"someone-else", &id], vec![]), &mut k, &mut Fixed(vec![Up::Yes], 0));
        assert_eq!(resp[0], OK);
        let v = cbor::decode(&resp[1..]).unwrap();
        assert_eq!(v.get_int(1).unwrap().get_text("id").unwrap().as_bytes(), Some(&id[..]));
        let auth = v.get_int(2).unwrap().as_bytes().unwrap();
        assert_eq!(auth.len(), 37);
        assert_eq!(auth[32], FLAG_UP);
        let sig = Signature::from_der(v.get_int(3).unwrap().as_bytes().unwrap()).unwrap();
        vk.verify(&[auth, &[0x22; 32][..]].concat(), &sig).unwrap();
    }

    #[test]
    fn silent_probe_needs_no_press() {
        let mut k = keys();
        let (id, _) = registered(&handle(&make_req("a.example", &[], vec![]), &mut k, &mut Fixed(vec![Up::Yes], 0)), "a.example");
        let opts = vec![(int(5), Value::Map(vec![(text("up"), Value::Bool(false))]))];
        let mut user = Fixed(vec![], 0);
        let resp = handle(&get_req("a.example", &[&id], opts), &mut k, &mut user);
        assert_eq!(resp[0], OK);
        assert_eq!(user.1, 0);
        let v = cbor::decode(&resp[1..]).unwrap();
        assert_eq!(v.get_int(2).unwrap().as_bytes().unwrap()[32], 0);
    }

    #[test]
    fn credentials_are_bound_to_their_site() {
        let mut k = keys();
        let (id, _) = registered(&handle(&make_req("a.example", &[], vec![]), &mut k, &mut Fixed(vec![Up::Yes], 0)), "a.example");
        let mut user = Fixed(vec![Up::Yes], 0);
        assert_eq!(handle(&get_req("b.example", &[&id], vec![]), &mut k, &mut user), vec![ERR_NO_CREDENTIALS]);
        assert_eq!(user.1, 0, "no press asked for a credential that isn't here");
        assert_eq!(handle(&get_req("a.example", &[], vec![]), &mut k, &mut user), vec![ERR_NO_CREDENTIALS]);
        // a changed id is not ours
        let mut bad = id.clone();
        bad[5] ^= 1;
        assert_eq!(handle(&get_req("a.example", &[&bad], vec![]), &mut k, &mut user), vec![ERR_NO_CREDENTIALS]);
        // another device (secret) doesn't know it
        let mut other = SoftKeys { secret: [8; 32], counter: 0 };
        assert_eq!(handle(&get_req("a.example", &[&id], vec![]), &mut other, &mut user), vec![ERR_NO_CREDENTIALS]);
    }

    #[test]
    fn exclude_list() {
        let mut k = keys();
        let (id, _) = registered(&handle(&make_req("a.example", &[], vec![]), &mut k, &mut Fixed(vec![Up::Yes], 0)), "a.example");
        let resp = handle(&make_req("a.example", &[&id], vec![]), &mut k, &mut Fixed(vec![Up::Yes], 0));
        assert_eq!(resp, vec![ERR_CREDENTIAL_EXCLUDED]);
        // excluded elsewhere: registers
        let resp = handle(&make_req("b.example", &[&id], vec![]), &mut k, &mut Fixed(vec![Up::Yes], 0));
        assert_eq!(resp[0], OK);
    }

    #[test]
    fn presence_failures_and_options() {
        let mut k = keys();
        let req = make_req("a.example", &[], vec![]);
        assert_eq!(handle(&req, &mut k, &mut Fixed(vec![Up::Timeout], 0)), vec![ERR_USER_ACTION_TIMEOUT]);
        assert_eq!(handle(&req, &mut k, &mut Fixed(vec![Up::Cancelled], 0)), vec![ERR_KEEPALIVE_CANCEL]);
        assert_eq!(handle(&req, &mut k, &mut Fixed(vec![Up::Denied], 0)), vec![ERR_OPERATION_DENIED]);
        let opt = |k: &str| vec![(int(7), Value::Map(vec![(text(k), Value::Bool(true))]))];
        assert_eq!(handle(&make_req("a.example", &[], opt("rk")), &mut k, &mut Fixed(vec![Up::Yes], 0)), vec![ERR_UNSUPPORTED_OPTION]);
        assert_eq!(handle(&make_req("a.example", &[], opt("uv")), &mut k, &mut Fixed(vec![Up::Yes], 0)), vec![ERR_UNSUPPORTED_OPTION]);
        // "touch to select" probe: press, then PIN_NOT_SET
        let mut user = Fixed(vec![Up::Yes], 0);
        let probe = make_req("a.example", &[], vec![(int(8), bytes(&[])), (int(9), int(1))]);
        assert_eq!(handle(&probe, &mut k, &mut user), vec![ERR_PIN_NOT_SET]);
        assert_eq!(user.1, 1);
        // only ES256
        let mut m = cbor::decode(&make_req("a.example", &[], vec![])[1..]).unwrap();
        if let Value::Map(ref mut e) = m {
            e[3].1 = Value::Array(vec![Value::Map(vec![(text("alg"), int(-8)), (text("type"), text("public-key"))])]);
        }
        let req = [&[CMD_MAKE_CREDENTIAL][..], &cbor::to_vec(&m)].concat();
        assert_eq!(handle(&req, &mut k, &mut Fixed(vec![Up::Yes], 0)), vec![ERR_UNSUPPORTED_ALGORITHM]);
    }

    #[test]
    fn info_and_bad_requests() {
        let mut k = keys();
        let mut user = Fixed(vec![], 0);
        let info = handle(&[CMD_GET_INFO], &mut k, &mut user);
        assert_eq!(info[0], OK);
        let v = cbor::decode(&info[1..]).unwrap();
        assert_eq!(v.get_int(1).unwrap().as_array().unwrap()[0].as_text(), Some("FIDO_2_0"));
        assert_eq!(v.get_int(3).unwrap().as_bytes(), Some(&AAGUID[..]));
        assert_eq!(v.get_int(4).unwrap().get_text("rk").unwrap().as_bool(), Some(false));
        // canonical: encoding the decoded value gives the same bytes
        assert_eq!(cbor::to_vec(&v), info[1..]);
        assert_eq!(handle(&[], &mut k, &mut user), vec![ERR_INVALID_COMMAND]);
        assert_eq!(handle(&[0x40], &mut k, &mut user), vec![ERR_INVALID_COMMAND]);
        assert_eq!(handle(&[CMD_MAKE_CREDENTIAL, 0xff], &mut k, &mut user), vec![ERR_INVALID_CBOR]);
        assert_eq!(handle(&[CMD_MAKE_CREDENTIAL, 0x01], &mut k, &mut user), vec![ERR_INVALID_CBOR]);
        assert_eq!(handle(&[CMD_MAKE_CREDENTIAL, 0xa0], &mut k, &mut user), vec![ERR_MISSING_PARAMETER]);
        assert_eq!(handle(&[CMD_RESET], &mut k, &mut user), vec![ERR_NOT_ALLOWED]);
        assert_eq!(user.1, 0);
    }

    #[test]
    fn der() {
        let mut s = [0u8; 64];
        s[0] = 0x80;
        s[63] = 1;
        let d = der_signature(&s);
        assert_eq!(&d[..5], &[0x30, 2 + 33 + 3, 0x02, 33, 0x00]);
        assert_eq!(&d[d.len() - 3..], &[0x02, 1, 1]);
        Signature::from_der(&der_signature(&[0x42; 64])).unwrap();
    }
}
