use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};

use super::*;
use crate::pin::{self, KeyAgreement, Protocol};
use crate::store::MemStore;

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
        self.counter = self.counter.wrapping_add(1);
        Some(sha256(&[b"nonce", &self.secret, &[self.counter]]))
    }
    fn public(&mut self, input: &[u8; 32]) -> Option<[u8; 64]> {
        Some(self.key(input).verifying_key().to_encoded_point(false).as_bytes()[1..].try_into().unwrap())
    }
    fn sign(&mut self, input: &[u8; 32], digest: &[u8; 32]) -> Option<[u8; 64]> {
        use p256::ecdsa::signature::hazmat::PrehashSigner;
        let s: Signature = self.key(input).sign_prehash(digest).ok()?;
        Some(s.to_bytes().into())
    }
    fn hmac_seed(&mut self) -> Option<Zeroizing<[u8; 32]>> { Some(Zeroizing::new(sha256(&[b"hmac", &self.secret]))) }
}

/// Answers presence from a script (then times out); `now` is the clock.
struct Fixed(Vec<Up>, usize, u64);
impl User for Fixed {
    fn presence(&mut self) -> Up {
        self.1 += 1;
        self.0.get(self.1 - 1).copied().unwrap_or(Up::Timeout)
    }
    fn now_ms(&self) -> u64 { self.2 }
}
fn yes() -> Fixed { Fixed(vec![Up::Yes; 8], 0, 1000) }

/// An authenticator with its device: keys, store.
struct Dev {
    a: Authenticator,
    k: SoftKeys,
    st: MemStore,
}

impl Dev {
    fn new() -> Self { Dev { a: Authenticator::new(), k: SoftKeys { secret: [7; 32], counter: 0 }, st: MemStore::new(20) } }
    fn call(&mut self, req: &[u8], user: &mut Fixed) -> Vec<u8> { self.a.handle(req, &mut self.k, user, &mut self.st) }
    fn ok(&mut self, req: &[u8]) -> Value {
        let r = self.call(req, &mut yes());
        assert_eq!(r[0], OK, "status {:02x}", r[0]);
        if r.len() == 1 { Value::Null } else { cbor::decode(&r[1..]).unwrap() }
    }
    /// The app restarts: same device, new run.
    fn restart(&mut self) { self.a = Authenticator::new(); }
}

fn req(cmd: u8, m: Vec<(Value, Value)>) -> Vec<u8> { [&[cmd][..], &cbor::to_vec(&Value::Map(m))].concat() }

fn make_req(rp: &str, user: &[u8], exclude: &[&[u8]], extra: Vec<(Value, Value)>) -> Vec<u8> {
    let mut m = vec![
        (int(1), bytes(&[0x11; 32])),
        (int(2), Value::Map(vec![(text("id"), text(rp)), (text("name"), text("Example"))])),
        (
            int(3),
            Value::Map(vec![
                (text("id"), bytes(user)),
                (text("name"), text("ada@example.com")),
                (text("displayName"), text("Ada")),
            ]),
        ),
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
    req(CMD_MAKE_CREDENTIAL, m)
}

fn descriptors(ids: &[&[u8]]) -> Value {
    Value::Array(ids.iter().map(|id| Value::Map(vec![(text("id"), bytes(id)), (text("type"), text("public-key"))])).collect())
}

fn get_req(rp: &str, allow: &[&[u8]], extra: Vec<(Value, Value)>) -> Vec<u8> {
    let mut m = vec![(int(1), text(rp)), (int(2), bytes(&[0x22; 32]))];
    if !allow.is_empty() {
        m.push((int(3), descriptors(allow)));
    }
    m.extend(extra);
    req(CMD_GET_ASSERTION, m)
}

fn rk() -> (Value, Value) { (int(7), Value::Map(vec![(text("rk"), Value::Bool(true))])) }

/// (credential id, verifying key, flags) from a makeCredential reply, checking the self
/// attestation on the way.
fn registered(resp: &[u8], rp: &str) -> (Vec<u8>, VerifyingKey, u8) {
    assert_eq!(resp[0], OK, "status {:02x}", resp[0]);
    let v = cbor::decode(&resp[1..]).unwrap();
    assert_eq!(v.get_int(1).unwrap().as_text(), Some("packed"));
    let auth = v.get_int(2).unwrap().as_bytes().unwrap();
    assert_eq!(&auth[..32], &sha256(&[rp.as_bytes()]));
    assert_eq!(auth[32] & (FLAG_UP | FLAG_AT), FLAG_UP | FLAG_AT);
    assert_eq!(&auth[33..37], &[0; 4]);
    assert_eq!(&auth[37..53], &AAGUID);
    let n = u16::from_be_bytes([auth[53], auth[54]]) as usize;
    assert_eq!(n, ID_LEN);
    let id = auth[55..55 + n].to_vec();
    // with the hmac-secret extension, its output follows the key
    let ext = cbor::to_vec(&Value::Map(vec![(text("hmac-secret"), Value::Bool(true))]));
    let end = if auth[32] & FLAG_ED != 0 {
        assert!(auth.ends_with(&ext));
        auth.len() - ext.len()
    } else {
        auth.len()
    };
    let cose = cbor::decode(&auth[55 + n..end]).unwrap();
    assert_eq!(cose.get_int(3).unwrap().as_int(), Some(-7));
    let x = cose.get_int(-2).unwrap().as_bytes().unwrap();
    let y = cose.get_int(-3).unwrap().as_bytes().unwrap();
    let vk = VerifyingKey::from_sec1_bytes(&[&[4][..], x, y].concat()).unwrap();
    let st = v.get_int(3).unwrap();
    assert_eq!(st.get_text("alg").unwrap().as_int(), Some(-7));
    let sig = Signature::from_der(st.get_text("sig").unwrap().as_bytes().unwrap()).unwrap();
    vk.verify(&[auth, &[0x11; 32][..]].concat(), &sig).unwrap();
    // canonical, so browsers' strict parsers take it
    assert_eq!(cbor::to_vec(&v), resp[1..]);
    (id, vk, auth[32])
}

/// Checks an assertion's signature; its (credential id, flags, user, numberOfCredentials).
fn asserted(v: &Value, vk: Option<&VerifyingKey>) -> (Vec<u8>, u8, Option<Value>, Option<i128>) {
    let id = v.get_int(1).unwrap().get_text("id").unwrap().as_bytes().unwrap().to_vec();
    let auth = v.get_int(2).unwrap().as_bytes().unwrap();
    assert_eq!(auth.len(), 37);
    if let Some(vk) = vk {
        let sig = Signature::from_der(v.get_int(3).unwrap().as_bytes().unwrap()).unwrap();
        vk.verify(&[auth, &[0x22; 32][..]].concat(), &sig).unwrap();
    }
    (id, auth[32], v.get_int(4).cloned(), v.get_int(5).and_then(Value::as_int))
}

/// The platform side of the PIN protocol.
struct Platform {
    p: Protocol,
    ka: KeyAgreement,
}

impl Platform {
    fn new(p: Protocol) -> Self { Platform { p, ka: KeyAgreement::new(&[0x55; 32]).unwrap() } }

    fn shared(&self, dev: &mut Dev) -> (Value, pin::Shared) {
        let r = dev.ok(&req(CMD_CLIENT_PIN, vec![(int(1), self.proto()), (int(2), int(2))]));
        pin::encapsulate(self.p, &self.ka, r.get_int(1).unwrap()).unwrap()
    }

    fn proto(&self) -> Value { int(if self.p == Protocol::One { 1 } else { 2 }) }

    fn padded(pin: &str) -> Vec<u8> {
        let mut b = pin.as_bytes().to_vec();
        b.resize(64, 0);
        b
    }

    fn set_pin(&self, dev: &mut Dev, pin: &str) -> Vec<u8> {
        let (cose, s) = self.shared(dev);
        let enc = self.p.encrypt(&s, &Self::padded(pin), &[3; 16]);
        let auth = self.p.authenticate(s.hmac_key(), &enc);
        dev.call(
            &req(CMD_CLIENT_PIN, vec![(int(1), self.proto()), (int(2), int(3)), (int(3), cose), (int(4), bytes(&auth)), (int(5), bytes(&enc))]),
            &mut yes(),
        )
    }

    fn hash_enc(&self, s: &pin::Shared, pin: &str) -> Vec<u8> { self.p.encrypt(s, &sha256(&[pin.as_bytes()])[..16], &[4; 16]) }

    /// A token for `perms` (and `rp`): the decrypted token, or the error.
    fn token(&self, dev: &mut Dev, pin: &str, perms: Option<u8>, rp: Option<&str>) -> Result<Vec<u8>, u8> {
        let (cose, s) = self.shared(dev);
        let mut m = vec![(int(1), self.proto()), (int(2), int(if perms.is_some() { 9 } else { 5 })), (int(3), cose), (int(6), bytes(&self.hash_enc(&s, pin)))];
        if let Some(p) = perms {
            m.push((int(9), int(p as i128)));
        }
        if let Some(r) = rp {
            m.push((int(10), text(r)));
        }
        let r = dev.call(&req(CMD_CLIENT_PIN, m), &mut yes());
        if r[0] != OK {
            return Err(r[0]);
        }
        let v = cbor::decode(&r[1..]).unwrap();
        Ok(self.p.decrypt(&s, v.get_int(2).unwrap().as_bytes().unwrap()).unwrap().to_vec())
    }

    fn param(&self, token: &[u8], msg: &[u8]) -> Vec<(Value, Value)> {
        vec![(int(8), bytes(&self.p.authenticate(token, msg))), (int(9), self.proto())]
    }
    fn ga_param(&self, token: &[u8]) -> Vec<(Value, Value)> {
        vec![(int(6), bytes(&self.p.authenticate(token, &[0x22; 32]))), (int(7), self.proto())]
    }

    fn cm(&self, dev: &mut Dev, token: &[u8], sub: u8, params: Option<Value>) -> Vec<u8> {
        let mut msg = vec![sub];
        let mut m = vec![(int(1), int(sub as i128))];
        if let Some(p) = params {
            msg.extend(cbor::to_vec(&p));
            m.push((int(2), p));
        }
        m.push((int(3), self.proto()));
        m.push((int(4), bytes(&self.p.authenticate(token, &msg))));
        dev.call(&req(CMD_CREDENTIAL_MANAGEMENT, m), &mut yes())
    }
}

fn retries(dev: &mut Dev) -> i128 {
    dev.ok(&req(CMD_CLIENT_PIN, vec![(int(1), int(2)), (int(2), int(1))])).get_int(3).unwrap().as_int().unwrap()
}

#[test]
fn register_then_sign_in() {
    let mut d = Dev::new();
    let (id, vk, flags) = registered(&d.call(&make_req("example.com", b"u1", &[], vec![]), &mut yes()), "example.com");
    assert_eq!(flags, FLAG_UP | FLAG_AT);
    assert_eq!(id[0], 2);
    let v = d.ok(&get_req("example.com", &[b"someone-else", &id], vec![]));
    let (got, flags, user, n) = asserted(&v, Some(&vk));
    assert_eq!((got, flags, user, n), (id, FLAG_UP, None, None));
    assert!(d.st.records.is_empty(), "non-discoverable: nothing stored");
}

#[test]
fn passkeys_are_device_bound_and_not_found_quietly() {
    let mut d = Dev::new();
    for user in [&b"u2"[..], b"u3"] {
        let (_, _, flags) = registered(&d.call(&make_req("example.com", user, &[], vec![rk()]), &mut yes()), "example.com");
        assert_eq!(flags, FLAG_UP | FLAG_AT, "no BE, no BS");
    }
    let v = d.ok(&get_req("example.com", &[], vec![]));
    let (_, flags, _, n) = asserted(&v, None);
    assert_eq!((flags, n), (FLAG_UP, Some(2)));
    let next = d.ok(&[CMD_GET_NEXT_ASSERTION]);
    assert_eq!(asserted(&next, None).1, FLAG_UP);
    // no touch, no PIN, no credential list: nothing found, and no touch asked for
    let mut user = Fixed(vec![], 0, 0);
    let quiet = vec![(int(5), Value::Map(vec![(text("up"), Value::Bool(false))]))];
    assert_eq!(d.call(&get_req("example.com", &[], quiet), &mut user), vec![ERR_NO_CREDENTIALS]);
    assert_eq!(user.1, 0);
}

#[test]
fn version_one_ids_work_until_a_reset() {
    let mut d = Dev::new();
    let rp_hash = sha256(&[b"a.example"]);
    let nonce = [9u8; 32];
    let input = sha256(&[&rp_hash, &nonce]);
    let public = d.k.public(&input).unwrap();
    let id = [&[1u8][..], &nonce, &tag(&public)].concat();
    assert_eq!(asserted(&d.ok(&get_req("a.example", &[&id], vec![])), None).0, id);
    assert_eq!(d.ok(&[CMD_RESET]), Value::Null);
    assert_eq!(d.call(&get_req("a.example", &[&id], vec![]), &mut yes()), vec![ERR_NO_CREDENTIALS]);
}

#[test]
fn silent_probe_needs_no_press() {
    let mut d = Dev::new();
    let (id, _, _) = registered(&d.call(&make_req("a.example", b"u", &[], vec![]), &mut yes()), "a.example");
    let mut user = Fixed(vec![], 0, 0);
    let r = d.call(&get_req("a.example", &[&id], vec![(int(5), Value::Map(vec![(text("up"), Value::Bool(false))]))]), &mut user);
    assert_eq!(r[0], OK);
    assert_eq!(user.1, 0);
    assert_eq!(asserted(&cbor::decode(&r[1..]).unwrap(), None).1, 0);
}

#[test]
fn credentials_are_bound_to_their_site_and_device() {
    let mut d = Dev::new();
    let (id, _, _) = registered(&d.call(&make_req("a.example", b"u", &[], vec![]), &mut yes()), "a.example");
    let mut user = Fixed(vec![Up::Yes], 0, 0);
    assert_eq!(d.call(&get_req("b.example", &[&id], vec![]), &mut user), vec![ERR_NO_CREDENTIALS]);
    assert_eq!(user.1, 0, "no press asked for a credential that isn't here");
    assert_eq!(d.call(&get_req("a.example", &[], vec![]), &mut user), vec![ERR_NO_CREDENTIALS]);
    let mut bad = id.clone();
    bad[5] ^= 1;
    assert_eq!(d.call(&get_req("a.example", &[&bad], vec![]), &mut user), vec![ERR_NO_CREDENTIALS]);
    let mut other = Dev::new();
    other.k.secret = [8; 32];
    assert_eq!(other.call(&get_req("a.example", &[&id], vec![]), &mut user), vec![ERR_NO_CREDENTIALS]);
}

#[test]
fn exclude_list() {
    let mut d = Dev::new();
    let (id, _, _) = registered(&d.call(&make_req("a.example", b"u", &[], vec![]), &mut yes()), "a.example");
    assert_eq!(d.call(&make_req("a.example", b"u", &[&id], vec![]), &mut yes()), vec![ERR_CREDENTIAL_EXCLUDED]);
    assert_eq!(d.call(&make_req("b.example", b"u", &[&id], vec![]), &mut yes())[0], OK);
}

#[test]
fn presence_failures_and_options() {
    let mut d = Dev::new();
    let r = make_req("a.example", b"u", &[], vec![]);
    assert_eq!(d.call(&r, &mut Fixed(vec![Up::Timeout], 0, 0)), vec![ERR_USER_ACTION_TIMEOUT]);
    assert_eq!(d.call(&r, &mut Fixed(vec![Up::Cancelled], 0, 0)), vec![ERR_KEEPALIVE_CANCEL]);
    assert_eq!(d.call(&r, &mut Fixed(vec![Up::Denied], 0, 0)), vec![ERR_OPERATION_DENIED]);
    let opt = |k: &str| vec![(int(7), Value::Map(vec![(text(k), Value::Bool(true))]))];
    assert_eq!(d.call(&make_req("a.example", b"u", &[], opt("uv")), &mut yes()), vec![ERR_UNSUPPORTED_OPTION]);
    // "touch to select": press, then PIN_NOT_SET (no PIN yet)
    let mut user = yes();
    assert_eq!(d.call(&make_req("a.example", b"u", &[], vec![(int(8), bytes(&[])), (int(9), int(1))]), &mut user), vec![ERR_PIN_NOT_SET]);
    assert_eq!(user.1, 1);
    let mut m = cbor::decode(&r[1..]).unwrap();
    if let Value::Map(ref mut e) = m {
        e[3].1 = Value::Array(vec![Value::Map(vec![(text("alg"), int(-8)), (text("type"), text("public-key"))])]);
    }
    assert_eq!(d.call(&[&[CMD_MAKE_CREDENTIAL][..], &cbor::to_vec(&m)].concat(), &mut yes()), vec![ERR_UNSUPPORTED_ALGORITHM]);
    assert_eq!(
        d.call(&get_req("a.example", &[], vec![(int(5), Value::Map(vec![(text("rk"), Value::Bool(true))]))]), &mut yes()),
        vec![ERR_UNSUPPORTED_OPTION]
    );
}

#[test]
fn info_and_bad_requests() {
    let mut d = Dev::new();
    let mut user = Fixed(vec![], 0, 0);
    let info = d.call(&[CMD_GET_INFO], &mut user);
    assert_eq!(info[0], OK);
    let v = cbor::decode(&info[1..]).unwrap();
    assert_eq!(cbor::to_vec(&v), info[1..], "canonical");
    let versions: Vec<_> = v.get_int(1).unwrap().as_array().unwrap().iter().map(|x| x.as_text().unwrap()).collect();
    assert_eq!(versions, ["FIDO_2_0", "FIDO_2_1_PRE", "FIDO_2_1"]);
    assert_eq!(v.get_int(3).unwrap().as_bytes(), Some(&AAGUID[..]));
    let o = v.get_int(4).unwrap();
    assert_eq!(o.get_text("rk").unwrap().as_bool(), Some(true));
    assert_eq!(o.get_text("clientPin").unwrap().as_bool(), Some(false));
    assert_eq!(o.get_text("credMgmt").unwrap().as_bool(), Some(true));
    assert_eq!(o.get_text("makeCredUvNotRqd").unwrap().as_bool(), Some(true));
    assert_eq!(v.get_int(6).unwrap().as_array().unwrap(), &[int(2), int(1)]);
    assert_eq!(v.get_int(20).unwrap().as_int(), Some(20));
    assert_eq!(d.call(&[], &mut user), vec![ERR_INVALID_COMMAND]);
    assert_eq!(d.call(&[0x40], &mut user), vec![ERR_INVALID_COMMAND]);
    assert_eq!(d.call(&[CMD_MAKE_CREDENTIAL, 0xff], &mut user), vec![ERR_INVALID_CBOR]);
    assert_eq!(d.call(&[CMD_MAKE_CREDENTIAL, 0x01], &mut user), vec![ERR_INVALID_CBOR]);
    assert_eq!(d.call(&[CMD_MAKE_CREDENTIAL, 0xa0], &mut user), vec![ERR_MISSING_PARAMETER]);
    assert_eq!(d.call(&[CMD_GET_NEXT_ASSERTION], &mut user), vec![ERR_NOT_ALLOWED]);
    assert_eq!(user.1, 0);
}

#[test]
fn passkey_without_a_pin() {
    let mut d = Dev::new();
    let (id, vk, flags) = registered(&d.call(&make_req("a.example", b"user-1", &[], vec![rk()]), &mut yes()), "a.example");
    assert_eq!(flags & FLAG_UV, 0);
    assert_eq!(d.st.records.len(), 1);
    // discovered without an allow list; no names without user verification
    let (got, flags, user, n) = asserted(&d.ok(&get_req("a.example", &[], vec![])), Some(&vk));
    assert_eq!((got, flags, n), (id.clone(), FLAG_UP, None));
    assert_eq!(user.unwrap(), Value::Map(vec![(text("id"), bytes(b"user-1"))]));
    // and with an allow list, as any credential
    assert_eq!(asserted(&d.ok(&get_req("a.example", &[&id], vec![])), Some(&vk)).0, id);
    // registering the same user again replaces it
    registered(&d.call(&make_req("a.example", b"user-1", &[], vec![rk()]), &mut yes()), "a.example");
    assert_eq!(d.st.records.len(), 1);
    assert_eq!(d.call(&get_req("b.example", &[], vec![]), &mut yes()), vec![ERR_NO_CREDENTIALS]);
}

#[test]
fn pin_then_passkeys_need_it() {
    for proto in [Protocol::Two, Protocol::One] {
        let mut d = Dev::new();
        let pf = Platform::new(proto);
        assert_eq!(pf.set_pin(&mut d, "123"), vec![ERR_PIN_POLICY_VIOLATION]);
        assert_eq!(pf.set_pin(&mut d, "1234"), vec![OK]);
        assert_eq!(pf.set_pin(&mut d, "5678"), vec![ERR_NOT_ALLOWED]);
        let info = d.ok(&[CMD_GET_INFO]);
        assert_eq!(info.get_int(4).unwrap().get_text("clientPin").unwrap().as_bool(), Some(true));

        // a passkey needs the PIN now; a plain security-key credential doesn't
        assert_eq!(d.call(&make_req("a.example", b"u", &[], vec![rk()]), &mut yes()), vec![ERR_PUAT_REQUIRED]);
        registered(&d.call(&make_req("a.example", b"u", &[], vec![]), &mut yes()), "a.example");
        // the touch-to-select probe says there is a PIN
        assert_eq!(d.call(&make_req("a.example", b"u", &[], vec![(int(8), bytes(&[])), (int(9), int(2))]), &mut yes()), vec![ERR_PIN_INVALID]);

        let t = pf.token(&mut d, "1234", Some(PERM_MC | PERM_GA), Some("a.example")).unwrap();
        assert_eq!(t.len(), 32);
        let mut extra = vec![rk()];
        extra.extend(pf.param(&t, &[0x11; 32]));
        let (id, vk, flags) = registered(&d.call(&make_req("a.example", b"u", &[], extra), &mut yes()), "a.example");
        assert_eq!(flags & FLAG_UV, FLAG_UV);
        // the token is bound to a.example
        let mut other = vec![rk()];
        other.extend(pf.param(&t, &[0x11; 32]));
        assert_eq!(d.call(&make_req("b.example", b"u", &[], other), &mut yes()), vec![ERR_PIN_AUTH_INVALID]);
        // a wrong MAC
        let mut bad = vec![rk()];
        bad.extend(pf.param(&t, &[0x12; 32]));
        assert_eq!(d.call(&make_req("a.example", b"u", &[], bad), &mut yes()), vec![ERR_PIN_AUTH_INVALID]);

        // sign in with the PIN: user verified, names included
        let v = d.ok(&get_req("a.example", &[], pf.ga_param(&t)));
        let (got, flags, user, _) = asserted(&v, Some(&vk));
        assert_eq!((got, flags), (id, FLAG_UP | FLAG_UV));
        let user = user.unwrap();
        assert_eq!(user.get_text("name").unwrap().as_text(), Some("ada@example.com"));
        assert_eq!(user.get_text("displayName").unwrap().as_text(), Some("Ada"));
        // with the PIN they are found without a touch too
        let mut quiet = pf.ga_param(&t);
        quiet.push((int(5), Value::Map(vec![(text("up"), Value::Bool(false))])));
        let mut none = Fixed(vec![], 0, 0);
        let r = d.call(&get_req("a.example", &[], quiet), &mut none);
        assert_eq!((r[0], none.1), (OK, 0));
        // a token with only mc can't sign in
        let t2 = pf.token(&mut d, "1234", Some(PERM_MC), Some("a.example")).unwrap();
        assert_eq!(d.call(&get_req("a.example", &[], pf.ga_param(&t2)), &mut yes()), vec![ERR_PIN_AUTH_INVALID]);
        // mc/ga need an rp; unknown permissions are refused
        assert_eq!(pf.token(&mut d, "1234", Some(PERM_GA), None), Err(ERR_MISSING_PARAMETER));
        assert_eq!(pf.token(&mut d, "1234", Some(0x20), None), Err(ERR_UNAUTHORIZED_PERMISSION));
        // the legacy getPinToken still works (mc and ga, any rp)
        let t3 = pf.token(&mut d, "1234", None, None).unwrap();
        assert_eq!(d.ok(&get_req("a.example", &[], pf.ga_param(&t3))).get_int(1).is_some(), true);
    }
}

#[test]
fn wrong_pins_count_down_and_block() {
    let mut d = Dev::new();
    let pf = Platform::new(Protocol::Two);
    pf.set_pin(&mut d, "correct horse");
    assert_eq!(retries(&mut d), 8);
    assert_eq!(pf.token(&mut d, "wrong", Some(PERM_GA), Some("a.example")), Err(ERR_PIN_INVALID));
    assert_eq!(pf.token(&mut d, "wrong", Some(PERM_GA), Some("a.example")), Err(ERR_PIN_INVALID));
    assert_eq!(pf.token(&mut d, "wrong", Some(PERM_GA), Some("a.example")), Err(ERR_PIN_AUTH_BLOCKED));
    // blocked until the app restarts, even with the right PIN; nothing more counted
    assert_eq!(pf.token(&mut d, "correct horse", Some(PERM_GA), Some("a.example")), Err(ERR_PIN_AUTH_BLOCKED));
    assert_eq!(retries(&mut d), 5);
    d.restart();
    assert!(pf.token(&mut d, "correct horse", Some(PERM_GA), Some("a.example")).is_ok());
    assert_eq!(retries(&mut d), 8);
    // eight wrong in all (restarting between threes): blocked for good
    for i in 0..8 {
        if i % 3 == 0 {
            d.restart();
        }
        let r = pf.token(&mut d, "nope", Some(PERM_GA), Some("a.example"));
        assert!(matches!(r, Err(ERR_PIN_INVALID | ERR_PIN_AUTH_BLOCKED | ERR_PIN_BLOCKED)), "{:?}", r);
    }
    d.restart();
    assert_eq!(retries(&mut d), 0);
    assert_eq!(pf.token(&mut d, "correct horse", Some(PERM_GA), Some("a.example")), Err(ERR_PIN_BLOCKED));
}

#[test]
fn a_retry_is_counted_before_the_pin_is_compared() {
    // the store fails the write that would count the try: the PIN isn't checked at all
    struct FailingWrites(MemStore, bool);
    impl Store for FailingWrites {
        fn read(&mut self, id: u16) -> Result<Option<Vec<u8>>, StoreError> { self.0.read(id) }
        fn write(&mut self, id: u16, d: &[u8]) -> Result<(), StoreError> {
            if self.1 { Err(StoreError::Failed) } else { self.0.write(id, d) }
        }
        fn delete(&mut self, id: u16) -> Result<(), StoreError> { self.0.delete(id) }
        fn list(&mut self) -> Result<Vec<u16>, StoreError> { self.0.list() }
        fn room(&mut self) -> usize { self.0.room() }
    }
    let mut d = Dev::new();
    let pf = Platform::new(Protocol::Two);
    pf.set_pin(&mut d, "1234");
    let mut st = FailingWrites(std::mem::take(&mut d.st), true);
    let (cose, s) = pf.shared(&mut d);
    let m = vec![(int(1), int(2)), (int(2), int(9)), (int(3), cose), (int(6), bytes(&pf.hash_enc(&s, "1234"))), (int(9), int(2)), (int(10), text("a.example"))];
    let r = d.a.handle(&req(CMD_CLIENT_PIN, m), &mut d.k, &mut yes(), &mut st);
    assert_eq!(r, vec![ERR_OTHER]);
    st.1 = false;
    d.st = st.0;
    assert_eq!(retries(&mut d), 8);
}

#[test]
fn change_pin() {
    let mut d = Dev::new();
    let pf = Platform::new(Protocol::Two);
    pf.set_pin(&mut d, "1234");
    let change = |d: &mut Dev, old: &str, new: &str| {
        let (cose, s) = pf.shared(d);
        let new_enc = pf.p.encrypt(&s, &Platform::padded(new), &[5; 16]);
        let hash_enc = pf.hash_enc(&s, old);
        let auth = pf.p.authenticate(s.hmac_key(), &[&new_enc[..], &hash_enc].concat());
        d.call(
            &req(CMD_CLIENT_PIN, vec![(int(1), int(2)), (int(2), int(4)), (int(3), cose), (int(4), bytes(&auth)), (int(5), bytes(&new_enc)), (int(6), bytes(&hash_enc))]),
            &mut yes(),
        )
    };
    assert_eq!(change(&mut d, "9999", "5678"), vec![ERR_PIN_INVALID]);
    assert_eq!(change(&mut d, "1234", "5678"), vec![OK]);
    assert_eq!(pf.token(&mut d, "1234", Some(PERM_GA), Some("a.example")), Err(ERR_PIN_INVALID));
    assert!(pf.token(&mut d, "5678", Some(PERM_GA), Some("a.example")).is_ok());
}

#[test]
fn several_accounts_newest_first() {
    let mut d = Dev::new();
    let pf = Platform::new(Protocol::Two);
    pf.set_pin(&mut d, "1234");
    let mut keys = Vec::new();
    for u in [&b"first"[..], b"second", b"third"] {
        let t = pf.token(&mut d, "1234", Some(PERM_MC), Some("a.example")).unwrap();
        let mut e = vec![rk()];
        e.extend(pf.param(&t, &[0x11; 32]));
        let (id, vk, _) = registered(&d.call(&make_req("a.example", u, &[], e), &mut yes()), "a.example");
        keys.push((u.to_vec(), id, vk));
    }
    let t = pf.token(&mut d, "1234", Some(PERM_GA), Some("a.example")).unwrap();
    let mut user = yes();
    let r = d.call(&get_req("a.example", &[], pf.ga_param(&t)), &mut user);
    let (id, flags, u, n) = asserted(&cbor::decode(&r[1..]).unwrap(), Some(&keys[2].2));
    assert_eq!((id, flags, n), (keys[2].1.clone(), FLAG_UP | FLAG_UV, Some(3)));
    assert_eq!(u.unwrap().get_text("id").unwrap().as_bytes(), Some(&b"third"[..]));
    for k in [&keys[1], &keys[0]] {
        let v = d.ok(&[CMD_GET_NEXT_ASSERTION]);
        let (id, flags, u, n) = asserted(&v, Some(&k.2));
        assert_eq!((id, flags, n), (k.1.clone(), FLAG_UP | FLAG_UV, None));
        assert_eq!(u.unwrap().get_text("id").unwrap().as_bytes(), Some(&k.0[..]));
    }
    assert_eq!(user.1, 1, "one touch for all three");
    assert_eq!(d.call(&[CMD_GET_NEXT_ASSERTION], &mut yes()), vec![ERR_NOT_ALLOWED]);
    // another command in between ends it
    d.call(&get_req("a.example", &[], pf.ga_param(&t)), &mut yes());
    d.call(&[CMD_GET_INFO], &mut yes());
    assert_eq!(d.call(&[CMD_GET_NEXT_ASSERTION], &mut yes()), vec![ERR_NOT_ALLOWED]);
}

#[test]
fn credential_management() {
    let mut d = Dev::new();
    let pf = Platform::new(Protocol::Two);
    pf.set_pin(&mut d, "1234");
    let mut ids = Vec::new();
    for (rp, u) in [("a.example", &b"ua1"[..]), ("a.example", b"ua2"), ("b.example", b"ub")] {
        let t = pf.token(&mut d, "1234", Some(PERM_MC), Some(rp)).unwrap();
        let mut e = vec![rk()];
        e.extend(pf.param(&t, &[0x11; 32]));
        ids.push(registered(&d.call(&make_req(rp, u, &[], e), &mut yes()), rp).0);
    }
    // non-discoverable ones aren't listed
    registered(&d.call(&make_req("c.example", b"x", &[], vec![]), &mut yes()), "c.example");

    let t = pf.token(&mut d, "1234", Some(PERM_CM), None).unwrap();
    let ok = |r: Vec<u8>| -> Value {
        assert_eq!(r[0], OK, "status {:02x}", r[0]);
        if r.len() == 1 { Value::Null } else { cbor::decode(&r[1..]).unwrap() }
    };
    let meta = ok(pf.cm(&mut d, &t, 1, None));
    assert_eq!(meta.get_int(1).unwrap().as_int(), Some(3));
    assert_eq!(meta.get_int(2).unwrap().as_int(), Some(16));

    let rp1 = ok(pf.cm(&mut d, &t, 2, None));
    assert_eq!(rp1.get_int(5).unwrap().as_int(), Some(2));
    let rp2 = ok(d.call(&req(CMD_CREDENTIAL_MANAGEMENT, vec![(int(1), int(3))]), &mut yes()));
    let mut rps: Vec<_> = [&rp1, &rp2].iter().map(|v| v.get_int(3).unwrap().get_text("id").unwrap().as_text().unwrap().to_string()).collect();
    rps.sort();
    assert_eq!(rps, ["a.example", "b.example"]);
    assert_eq!(rp1.get_int(4).unwrap().as_bytes().unwrap(), &sha256(&[rps.iter().find(|r| rp1.get_int(3).unwrap().get_text("id").unwrap().as_text() == Some(r)).unwrap().as_bytes()]));
    assert_eq!(d.call(&req(CMD_CREDENTIAL_MANAGEMENT, vec![(int(1), int(3))]), &mut yes()), vec![ERR_NOT_ALLOWED]);

    let a_hash = Value::Map(vec![(int(1), bytes(&sha256(&[b"a.example"])))]);
    let c1 = ok(pf.cm(&mut d, &t, 4, Some(a_hash.clone())));
    assert_eq!(c1.get_int(9).unwrap().as_int(), Some(2));
    assert_eq!(c1.get_int(6).unwrap().get_text("id").unwrap().as_bytes(), Some(&b"ua2"[..]));
    assert_eq!(c1.get_int(7).unwrap().get_text("id").unwrap().as_bytes(), Some(&ids[1][..]));
    assert!(c1.get_int(8).is_some());
    let c2 = ok(d.call(&req(CMD_CREDENTIAL_MANAGEMENT_PRE, vec![(int(1), int(5))]), &mut yes()));
    assert_eq!(c2.get_int(6).unwrap().get_text("id").unwrap().as_bytes(), Some(&b"ua1"[..]));

    // rename, then delete ua1
    let cred = Value::Map(vec![(text("id"), bytes(&ids[0])), (text("type"), text("public-key"))]);
    let upd = Value::Map(vec![
        (int(2), cred.clone()),
        (int(3), Value::Map(vec![(text("id"), bytes(b"ua1")), (text("name"), text("new name"))])),
    ]);
    ok(pf.cm(&mut d, &t, 7, Some(upd)));
    let c = ok(pf.cm(&mut d, &t, 4, Some(a_hash.clone())));
    let c = if c.get_int(6).unwrap().get_text("id").unwrap().as_bytes() == Some(b"ua1") { c } else { ok(d.call(&req(CMD_CREDENTIAL_MANAGEMENT, vec![(int(1), int(5))]), &mut yes())) };
    assert_eq!(c.get_int(6).unwrap().get_text("name").unwrap().as_text(), Some("new name"));
    assert_eq!(c.get_int(6).unwrap().get_text("displayName"), None);
    // another user's id can't be written over it
    let wrong = Value::Map(vec![(int(2), cred.clone()), (int(3), Value::Map(vec![(text("id"), bytes(b"ub"))]))]);
    assert_eq!(pf.cm(&mut d, &t, 7, Some(wrong)), vec![ERR_INVALID_PARAMETER]);
    ok(pf.cm(&mut d, &t, 6, Some(Value::Map(vec![(int(2), cred.clone())]))));
    assert_eq!(pf.cm(&mut d, &t, 6, Some(Value::Map(vec![(int(2), cred)]))), vec![ERR_NO_CREDENTIALS]);
    assert_eq!(ok(pf.cm(&mut d, &t, 1, None)).get_int(1).unwrap().as_int(), Some(2));
    // the deleted one no longer signs in
    let tg = pf.token(&mut d, "1234", Some(PERM_GA), Some("a.example")).unwrap();
    let (got, _, _, n) = asserted(&d.ok(&get_req("a.example", &[], pf.ga_param(&tg))), None);
    assert_eq!((got, n), (ids[1].clone(), None));

    // a token without cm, or a wrong MAC, can't manage
    let tga = pf.token(&mut d, "1234", Some(PERM_GA), Some("a.example")).unwrap();
    assert_eq!(pf.cm(&mut d, &tga, 1, None), vec![ERR_PIN_AUTH_INVALID]);
    assert_eq!(d.call(&req(CMD_CREDENTIAL_MANAGEMENT, vec![(int(1), int(1)), (int(3), int(2))]), &mut yes()), vec![ERR_PUAT_REQUIRED]);
    // a cm token bound to an rp sees only that rp
    let tb = pf.token(&mut d, "1234", Some(PERM_CM), Some("b.example")).unwrap();
    assert_eq!(pf.cm(&mut d, &tb, 2, None), vec![ERR_PIN_AUTH_INVALID]);
    assert_eq!(pf.cm(&mut d, &tb, 4, Some(a_hash)), vec![ERR_PIN_AUTH_INVALID]);
}

#[test]
fn store_full() {
    let mut d = Dev::new();
    d.st.capacity = 2;
    registered(&d.call(&make_req("a.example", b"1", &[], vec![rk()]), &mut yes()), "a.example");
    registered(&d.call(&make_req("a.example", b"2", &[], vec![rk()]), &mut yes()), "a.example");
    let mut user = yes();
    assert_eq!(d.call(&make_req("a.example", b"3", &[], vec![rk()]), &mut user), vec![ERR_KEY_STORE_FULL]);
    assert_eq!(user.1, 0, "full is said before the touch");
    // replacing one still works
    registered(&d.call(&make_req("a.example", b"2", &[], vec![rk()]), &mut yes()), "a.example");
}

#[test]
fn reset() {
    let mut d = Dev::new();
    let pf = Platform::new(Protocol::Two);
    let (plain, _, _) = registered(&d.call(&make_req("a.example", b"u", &[], vec![]), &mut yes()), "a.example");
    let (disc, _, _) = registered(&d.call(&make_req("a.example", b"v", &[], vec![rk()]), &mut yes()), "a.example");
    pf.set_pin(&mut d, "1234");
    // too late after the start
    assert_eq!(d.call(&[CMD_RESET], &mut Fixed(vec![Up::Yes], 0, RESET_WINDOW_MS + 1)), vec![ERR_NOT_ALLOWED]);
    assert_eq!(d.call(&[CMD_RESET], &mut Fixed(vec![Up::Timeout], 0, 0)), vec![ERR_USER_ACTION_TIMEOUT]);
    assert_eq!(d.ok(&[CMD_RESET]), Value::Null);
    // every credential is gone, discoverable or not, and so is the PIN
    assert_eq!(d.call(&get_req("a.example", &[&plain], vec![]), &mut yes()), vec![ERR_NO_CREDENTIALS]);
    assert_eq!(d.call(&get_req("a.example", &[&disc], vec![]), &mut yes()), vec![ERR_NO_CREDENTIALS]);
    assert_eq!(d.call(&get_req("a.example", &[], vec![]), &mut yes()), vec![ERR_NO_CREDENTIALS]);
    assert_eq!(d.ok(&[CMD_GET_INFO]).get_int(4).unwrap().get_text("clientPin").unwrap().as_bool(), Some(false));
    assert_eq!(d.st.records.len(), 1, "only the config, with the new generation");
    // new credentials work
    let (id, _, _) = registered(&d.call(&make_req("a.example", b"u", &[], vec![]), &mut yes()), "a.example");
    assert_eq!(asserted(&d.ok(&get_req("a.example", &[&id], vec![])), None).0, id);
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


// --- hmac-secret (CTAP 2.1 section 12.5) ---

/// The hmac-secret extension input for `salts` (32 or 64 bytes), and the shared keys to read
/// the output with.
fn hmac_ext(pf: &Platform, d: &mut Dev, salts: &[u8], bad_auth: bool) -> ((Value, Value), pin::Shared) {
    let (cose, s) = pf.shared(d);
    let enc = pf.p.encrypt(&s, salts, &[6; 16]);
    let mut auth = pf.p.authenticate(s.hmac_key(), &enc);
    if bad_auth {
        auth[0] ^= 1;
    }
    let h = Value::Map(vec![(int(1), cose), (int(2), bytes(&enc)), (int(3), bytes(&auth)), (int(4), pf.proto())]);
    ((int(4), Value::Map(vec![(text("hmac-secret"), h)])), s)
}

/// The decrypted hmac-secret output of a getAssertion reply (None: no extension), checking the
/// signature over the whole authenticator data.
fn hmac_out(resp: &[u8], vk: &VerifyingKey, pf: &Platform, s: &pin::Shared) -> (u8, Option<Vec<u8>>) {
    assert_eq!(resp[0], OK, "status {:02x}", resp[0]);
    let v = cbor::decode(&resp[1..]).unwrap();
    let auth = v.get_int(2).unwrap().as_bytes().unwrap();
    let sig = Signature::from_der(v.get_int(3).unwrap().as_bytes().unwrap()).unwrap();
    vk.verify(&[auth, &[0x22; 32][..]].concat(), &sig).unwrap();
    if auth[32] & FLAG_ED == 0 {
        assert_eq!(auth.len(), 37);
        return (auth[32], None);
    }
    let ext = cbor::decode(&auth[37..]).unwrap();
    let enc = ext.get_text("hmac-secret").unwrap().as_bytes().unwrap();
    (auth[32], Some(pf.p.decrypt(s, enc).unwrap().to_vec()))
}

#[test]
fn get_info_lists_hmac_secret() {
    let mut d = Dev::new();
    let info = d.ok(&[CMD_GET_INFO]);
    assert_eq!(info.get_int(2).unwrap().as_array().unwrap(), &[text("hmac-secret")]);
}

#[test]
fn hmac_secret_outputs() {
    for p in [Protocol::One, Protocol::Two] {
        let mut d = Dev::new();
        let pf = Platform::new(p);
        let ext = (int(6), Value::Map(vec![(text("hmac-secret"), Value::Bool(true))]));
        let (id, vk, flags) = registered(&d.call(&make_req("a.example", b"u1", &[], vec![ext]), &mut yes()), "a.example");
        assert_ne!(flags & FLAG_ED, 0, "makeCredential says hmac-secret: true");
        let (s1, s2) = ([1u8; 32], [2u8; 32]);

        let (e, s) = hmac_ext(&pf, &mut d, &s1, false);
        let (flags, one) = hmac_out(&d.call(&get_req("a.example", &[&id], vec![e]), &mut yes()), &vk, &pf, &s);
        assert_eq!(flags & (FLAG_UP | FLAG_ED), FLAG_UP | FLAG_ED);
        let one = one.unwrap();
        assert_eq!(one.len(), 32);
        // the same salt: the same output, also in a later run of the app
        d.restart();
        let (e, s) = hmac_ext(&pf, &mut d, &s1, false);
        assert_eq!(hmac_out(&d.call(&get_req("a.example", &[&id], vec![e]), &mut yes()), &vk, &pf, &s).1.unwrap(), one);
        // two salts: the first output again, and another
        let (e, s) = hmac_ext(&pf, &mut d, &[s1, s2].concat(), false);
        let two = hmac_out(&d.call(&get_req("a.example", &[&id], vec![e]), &mut yes()), &vk, &pf, &s).1.unwrap();
        assert_eq!((two.len(), &two[..32]), (64, &one[..]));
        assert_ne!(&two[32..], &one[..]);

        // with the PIN: another CredRandom (CTAP: CredRandomWithUV)
        assert_eq!(pf.set_pin(&mut d, "1234")[0], OK);
        let t = pf.token(&mut d, "1234", Some(PERM_GA), Some("a.example")).unwrap();
        let (e, s) = hmac_ext(&pf, &mut d, &s1, false);
        let mut m = pf.ga_param(&t);
        m.push(e);
        let (flags, uv) = hmac_out(&d.call(&get_req("a.example", &[&id], m), &mut yes()), &vk, &pf, &s);
        assert_ne!(flags & FLAG_UV, 0);
        assert_ne!(uv.unwrap(), one);

        // another credential: another output
        let (id2, vk2, _) = registered(&d.call(&make_req("b.example", b"u1", &[], vec![]), &mut yes()), "b.example");
        let (e, s) = hmac_ext(&pf, &mut d, &s1, false);
        assert_ne!(hmac_out(&d.call(&get_req("b.example", &[&id2], vec![e]), &mut yes()), &vk2, &pf, &s).1.unwrap(), one);
    }
}

#[test]
fn hmac_secret_refusals() {
    let mut d = Dev::new();
    let pf = Platform::new(Protocol::Two);
    let (id, vk, _) = registered(&d.call(&make_req("a.example", b"u1", &[], vec![]), &mut yes()), "a.example");
    // a wrong saltAuth is refused before the touch
    let (e, _) = hmac_ext(&pf, &mut d, &[1; 32], true);
    let mut user = yes();
    assert_eq!(d.call(&get_req("a.example", &[&id], vec![e]), &mut user), vec![ERR_PIN_AUTH_INVALID]);
    assert_eq!(user.1, 0, "no touch asked for");
    // salts of the wrong length
    let (e, _) = hmac_ext(&pf, &mut d, &[1; 48], false);
    assert_eq!(d.call(&get_req("a.example", &[&id], vec![e]), &mut yes()), vec![ERR_INVALID_LENGTH]);
    // the app restarted since the platform got its key agreement: no key to match
    let (e, _) = hmac_ext(&pf, &mut d, &[1; 32], false);
    d.restart();
    assert_eq!(d.call(&get_req("a.example", &[&id], vec![e]), &mut yes()), vec![ERR_PIN_AUTH_INVALID]);
    // no touch (up: false): no secret
    let (e, s) = hmac_ext(&pf, &mut d, &[1; 32], false);
    let up_false = (int(5), Value::Map(vec![(text("up"), Value::Bool(false))]));
    let (flags, out) = hmac_out(&d.call(&get_req("a.example", &[&id], vec![e, up_false]), &mut yes()), &vk, &pf, &s);
    assert_eq!((flags & FLAG_UP, out), (0, None));
    // nobody touched: an error, no secret
    let (e, _) = hmac_ext(&pf, &mut d, &[1; 32], false);
    assert_eq!(d.call(&get_req("a.example", &[&id], vec![e]), &mut Fixed(vec![], 0, 1000)), vec![ERR_USER_ACTION_TIMEOUT]);
    // extensions that aren't a map
    assert_eq!(d.call(&get_req("a.example", &[&id], vec![(int(4), int(1))]), &mut yes()), vec![ERR_INVALID_CBOR]);
}

#[test]
fn hmac_secret_for_every_passkey_of_a_site() {
    // getNextAssertion answers hmac-secret too, for each credential
    let mut d = Dev::new();
    let pf = Platform::new(Protocol::Two);
    assert_eq!(pf.set_pin(&mut d, "1234")[0], OK);
    let mut vks = vec![];
    for u in [b"u1", b"u2"] {
        let t = pf.token(&mut d, "1234", Some(PERM_MC), Some("a.example")).unwrap();
        let mut m = pf.param(&t, &[0x11; 32]);
        m.push(rk());
        vks.push(registered(&d.call(&make_req("a.example", u, &[], m), &mut yes()), "a.example"));
    }
    let t = pf.token(&mut d, "1234", Some(PERM_GA), Some("a.example")).unwrap();
    let (e, s) = hmac_ext(&pf, &mut d, &[1; 32], false);
    let mut m = pf.ga_param(&t);
    m.push(e);
    let first = d.call(&get_req("a.example", &[], m), &mut yes());
    let id_of = |r: &[u8]| cbor::decode(&r[1..]).unwrap().get_int(1).unwrap().get_text("id").unwrap().as_bytes().unwrap().to_vec();
    let vk_of = |id: &[u8]| vks.iter().find(|(i, _, _)| i == id).map(|(_, vk, _)| vk.clone()).unwrap();
    let a = hmac_out(&first, &vk_of(&id_of(&first)), &pf, &s).1.unwrap();
    let next = d.call(&[CMD_GET_NEXT_ASSERTION], &mut yes());
    let b = hmac_out(&next, &vk_of(&id_of(&next)), &pf, &s).1.unwrap();
    assert_ne!(a, b);
}
