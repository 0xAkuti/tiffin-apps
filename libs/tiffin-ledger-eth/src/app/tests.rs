use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};

use super::*;
use zeroize::Zeroizing;

fn hex(s: &str) -> Vec<u8> {
    let s = s.trim_start_matches("0x");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// BIP 39 "abandon abandon ... about", no passphrase: its seed. Its m/44'/60'/0'/0/0 address is
/// 0x9858EfFD232B4033E47d90003D41EC34EcaEda94 in every wallet.
const SEED: &str = "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";
const ADDRESS: &str = "9858EfFD232B4033E47d90003D41EC34EcaEda94";
const H: u32 = bip32::HARDENED;
const PATH: [u32; 5] = [44 | H, 60 | H, H, 0, 0];

struct Dev {
    answers: Vec<bool>,
    asked: Vec<Ask>,
}

impl Device for Dev {
    fn public(&mut self, path: &[u32]) -> Option<([u8; 65], [u8; 32])> { bip32::public(&hex(SEED), path) }
    fn sign(&mut self, path: &[u32], hash: &[u8; 32]) -> Option<([u8; 64], u8)> { bip32::sign(&hex(SEED), path, hash) }
    fn approve(&mut self, ask: Ask) -> bool {
        self.asked.push(ask);
        if self.answers.is_empty() { false } else { self.answers.remove(0) }
    }
}

/// The device's part: `m/44'/60'` of the seed (the key service derives it with its own BIP 32).
fn branch_of(seed: &[u8]) -> Zeroizing<[u8; 64]> {
    let (k, c) = bip32::node(seed, &BRANCH).unwrap();
    let mut out = Zeroizing::new([0u8; 64]);
    out[..32].copy_from_slice(&k.to_bytes());
    out[32..].copy_from_slice(&c[..]);
    out
}

#[test]
fn the_branch_is_the_key_services() {
    // m/44'/60' of "abandon ... about" as tiffin-wallet (xous-core) derives it on the device
    let b = branch_of(&hex(SEED));
    assert_eq!(b[..32], hex("eea62fd3712ad7ff27f7145280d07f0041a51ef2f35432d6b488cb294cf79bef")[..]);
    assert_eq!(b[32..], hex("ff0603122d4dc5bf9b36606ef1b1b6e5a6c9e79fc6a4b08f7e871eee10457a71")[..]);
}

#[test]
fn paths_outside_the_branch_are_refused() {
    let mut app = EthApp::new();
    for p in [&[44 | H, H, H, 0, 0][..], &[44 | H][..], &[H, 60 | H, H][..], &[49 | H, 60 | H, H, 0, 0][..]] {
        let r = app.handle(&apdu(0xE0, 0x02, 0, 0, &path_bytes(p)), &mut yes());
        assert_eq!(r, vec![0x6A, 0x80], "{:?}", p);
    }
    // the branch itself and anything below it are fine
    let r = app.handle(&apdu(0xE0, 0x02, 0, 0, &path_bytes(&[44 | H, 60 | H])), &mut yes());
    assert_eq!(r[r.len() - 2..], [0x90, 0x00]);
}

fn yes() -> Dev { Dev { answers: vec![true; 8], asked: vec![] } }

fn apdu(cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Vec<u8> {
    [&[cla, ins, p1, p2, data.len() as u8][..], data].concat()
}

fn path_bytes(p: &[u32]) -> Vec<u8> {
    let mut out = vec![p.len() as u8];
    for x in p {
        out.extend_from_slice(&x.to_be_bytes());
    }
    out
}

fn ok(resp: &[u8]) -> &[u8] {
    assert_eq!(&resp[resp.len() - 2..], &[0x90, 0x00], "status {:02x?}", &resp[resp.len() - 2..]);
    &resp[..resp.len() - 2]
}

/// The address `sig` (v r s, `v` already turned into a parity) recovers to for `hash`.
fn recover(hash: &[u8; 32], parity: u8, rs: &[u8]) -> String {
    let sig = Signature::from_slice(rs).unwrap();
    assert!(sig.normalize_s().is_none(), "low s");
    let vk = VerifyingKey::recover_from_prehash(hash, &sig, RecoveryId::from_byte(parity).unwrap()).unwrap();
    let p = vk.to_encoded_point(false);
    checksummed(&keccak(&[&p.as_bytes()[1..]])[12..].try_into().unwrap())
}

#[test]
fn address_matches_other_wallets() {
    let mut a = EthApp::new();
    let mut d = yes();
    let r = a.handle(&apdu(0xE0, 0x02, 0, 0, &path_bytes(&PATH)), &mut d);
    let r = ok(&r);
    assert_eq!((r[0], r[1]), (65, 4));
    assert_eq!(r[66], 40);
    assert_eq!(&r[67..107], ADDRESS.as_bytes());
    assert_eq!(r.len(), 107);
    assert!(d.asked.is_empty(), "no touch without P1 01");
    // with the chain code and a chain id; P1 01 asks for a touch
    let r = a.handle(&apdu(0xE0, 0x02, 1, 1, &[path_bytes(&PATH), 1u64.to_be_bytes().to_vec()].concat()), &mut d);
    assert_eq!(ok(&r).len(), 107 + 32);
    assert_eq!(d.asked, [Ask::Address]);
    let mut no = Dev { answers: vec![false], asked: vec![] };
    assert_eq!(a.handle(&apdu(0xE0, 0x02, 1, 0, &path_bytes(&PATH)), &mut no), [0x69, 0x85]);
    // bad input
    assert_eq!(a.handle(&apdu(0xE0, 0x02, 2, 0, &path_bytes(&PATH)), &mut d), [0x6B, 0x00]);
    assert_eq!(a.handle(&apdu(0xE0, 0x02, 0, 0, &path_bytes(&[1; 11])), &mut d), [0x6A, 0x80]);
    assert_eq!(a.handle(&apdu(0xE0, 0x02, 0, 0, &[path_bytes(&PATH), vec![1]].concat()), &mut d), [0x6A, 0x80]);
}

#[test]
fn eip155_vector() {
    // EIP-155's example: key 0x4646...46, nonce 9, 20 gwei, 21000, to 0x3535..35, 1 ether, chain 1
    let key = SigningKey::from_slice(&[0x46; 32]).unwrap();
    let tx = hex("ec098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a764000080018080");
    let hash = keccak(&[&tx]);
    assert_eq!(hash[..], hex("daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53")[..]);
    let (sig, rec) = key.sign_prehash_recoverable(&hash).unwrap();
    // RFC 6979, low s: the same r and s as the EIP, v = 37 = 1 * 2 + 35 + 0
    assert_eq!(sig.to_bytes()[..32], hex("28ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276")[..]);
    assert_eq!(sig.to_bytes()[32..], hex("67cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83")[..]);
    assert_eq!(rec.to_byte() & 1, 0);
}

fn sign_tx_chunks(a: &mut EthApp, d: &mut Dev, tx: &[u8]) -> Vec<u8> {
    // as hw-app-eth: path then RLP, 255-byte chunks
    let payload = [path_bytes(&PATH), tx.to_vec()].concat();
    let chunks: Vec<&[u8]> = payload.chunks(255).collect();
    let mut last = vec![];
    for (i, c) in chunks.iter().enumerate() {
        last = a.handle(&apdu(0xE0, 0x04, if i == 0 { 0 } else { 0x80 }, 0, c), d);
        if i + 1 < chunks.len() {
            assert_eq!(last, [0x90, 0x00], "chunk {i}");
        }
    }
    last
}

#[test]
fn legacy_transaction() {
    let tx = hex("ec098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a764000080018080");
    let mut a = EthApp::new();
    let mut d = yes();
    let r = sign_tx_chunks(&mut a, &mut d, &tx);
    let r = ok(&r);
    assert_eq!(r.len(), 65);
    assert!(r[0] == 37 || r[0] == 38, "chain 1: 37 + parity, got {}", r[0]);
    assert_eq!(recover(&keccak(&[&tx]), r[0] - 37, &r[1..]), ADDRESS);
    assert_eq!(d.asked, [Ask::Transaction]);
    // a large chain id (Sepolia, 11155111): the low byte of chainId * 2 + 35, plus the parity
    let mut tx = hex("f0098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a764000080");
    tx.extend(hex("83aa36a78080"));
    tx[0] = 0xc0 + (tx.len() - 1) as u8;
    let r = sign_tx_chunks(&mut a, &mut d, &tx);
    let v = ok(&r)[0];
    let base = (11155111u64 * 2 + 35) as u8;
    let parity = v.wrapping_sub(base);
    assert!(parity <= 1);
    assert_eq!(recover(&keccak(&[&tx]), parity, &ok(&r)[1..]), ADDRESS);
    // without a chain id: 27 + parity
    let mut tx = hex("e9098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a764000080");
    tx[0] = 0xc0 + (tx.len() - 1) as u8;
    let r = sign_tx_chunks(&mut a, &mut d, &tx);
    let v = ok(&r)[0];
    assert!(v == 27 || v == 28);
    assert_eq!(recover(&keccak(&[&tx]), v - 27, &ok(&r)[1..]), ADDRESS);
}

#[test]
fn typed_transaction_in_chunks() {
    // EIP-1559 with 600 bytes of calldata: three chunks
    let mut body = hex("01808502540be4008504a817c800825208943535353535353535353535353535353535353535880de0b6b3a7640000");
    body.extend([0xb9, 0x02, 0x58]);
    body.extend((0..600).map(|i| i as u8));
    body.push(0xc0);
    let mut tx = vec![0x02, 0xf9];
    tx.extend((body.len() as u16).to_be_bytes());
    tx.extend(&body);
    let mut a = EthApp::new();
    let mut d = yes();
    let r = sign_tx_chunks(&mut a, &mut d, &tx);
    let r = ok(&r);
    assert!(r[0] <= 1, "typed: the parity");
    assert_eq!(recover(&keccak(&[&tx]), r[0], &r[1..]), ADDRESS);
}

/// A list of `items` (RLP encoded already), with a long header.
fn rlp_list(items: &[u8]) -> Vec<u8> {
    let n = items.len().to_be_bytes();
    let n = &n[n.iter().position(|&b| b != 0).unwrap()..];
    [vec![0xf7 + n.len() as u8], n.to_vec(), items.to_vec()].concat()
}

/// 40 KiB of creation code as an RLP string.
fn creation_code() -> Vec<u8> { [vec![0xb9, 0xa0, 0x00], (0..0xa000).map(|i| (i * 7 % 256) as u8).collect()].concat() }

#[test]
fn contract_creation_larger_than_any_buffer() {
    let mut a = EthApp::new();
    let mut d = yes();
    // EIP-1559, no `to`: [chain id, nonce, tip, max fee, gas, to, value, data, access list]
    let items = [hex("83aa36a7038502540be4008504a817c800839896808080"), creation_code(), vec![0xc0]].concat();
    let tx = [vec![0x02], rlp_list(&items)].concat();
    let r = sign_tx_chunks(&mut a, &mut d, &tx);
    let r = ok(&r);
    assert!(r[0] <= 1);
    assert_eq!(recover(&keccak(&[&tx]), r[0], &r[1..]), ADDRESS);
    // legacy, EIP-155 Sepolia: the chain id comes after the code
    let items = [hex("098504a817c800839896808080"), creation_code(), hex("83aa36a78080")].concat();
    let tx = rlp_list(&items);
    let r = sign_tx_chunks(&mut a, &mut d, &tx);
    let v = ok(&r)[0];
    let parity = v.wrapping_sub((11155111u64 * 2 + 35) as u8);
    assert!(parity <= 1);
    assert_eq!(recover(&keccak(&[&tx]), parity, &ok(&r)[1..]), ADDRESS);
    assert_eq!(d.asked, [Ask::Transaction, Ask::Transaction]);
}

#[test]
fn transaction_refusals_and_bad_input() {
    let tx = hex("ec098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a764000080018080");
    let mut a = EthApp::new();
    let mut no = Dev { answers: vec![false], asked: vec![] };
    assert_eq!(sign_tx_chunks(&mut a, &mut no, &tx), [0x69, 0x85]);
    // a following chunk with nothing started
    assert_eq!(a.handle(&apdu(0xE0, 0x04, 0x80, 0, &tx), &mut yes()), [0x69, 0x85]);
    // not a transaction; too long for its RLP; the clear-signing P2s
    assert_eq!(a.handle(&apdu(0xE0, 0x04, 0, 0, &[path_bytes(&PATH), vec![0x80, 1]].concat()), &mut yes()), [0x6A, 0x80]);
    let mut long = tx.clone();
    long.push(0);
    assert_eq!(a.handle(&apdu(0xE0, 0x04, 0, 0, &[path_bytes(&PATH), long].concat()), &mut yes()), [0x6A, 0x80]);
    assert_eq!(a.handle(&apdu(0xE0, 0x04, 0, 1, &path_bytes(&PATH)), &mut yes()), [0x6B, 0x00]);
}

#[test]
fn personal_message() {
    let msg: Vec<u8> = (0..400).map(|i| (i % 251) as u8).collect();
    let first = [path_bytes(&PATH), (msg.len() as u32).to_be_bytes().to_vec(), msg[..200].to_vec()].concat();
    let mut a = EthApp::new();
    let mut d = yes();
    assert_eq!(a.handle(&apdu(0xE0, 0x08, 0, 0, &first), &mut d), [0x90, 0x00]);
    assert!(d.asked.is_empty());
    let r = a.handle(&apdu(0xE0, 0x08, 0x80, 0, &msg[200..]), &mut d);
    let r = ok(&r);
    let hash = keccak(&[b"\x19Ethereum Signed Message:\n400", &msg]);
    assert_eq!(recover(&hash, r[0] - 27, &r[1..]), ADDRESS);
    assert_eq!(d.asked, [Ask::Message]);
    // 20 KiB in 255-byte chunks, as hw-app-eth sends it
    let msg: Vec<u8> = (0..20 * 1024).map(|i| (i % 253) as u8).collect();
    let payload = [path_bytes(&PATH), (msg.len() as u32).to_be_bytes().to_vec(), msg.clone()].concat();
    let mut r = vec![];
    for (i, c) in payload.chunks(255).enumerate() {
        r = a.handle(&apdu(0xE0, 0x08, if i == 0 { 0 } else { 0x80 }, 0, c), &mut d);
    }
    let r = ok(&r);
    let hash = keccak(&[b"\x19Ethereum Signed Message:\n20480", &msg]);
    assert_eq!(recover(&hash, r[0] - 27, &r[1..]), ADDRESS);
    // more than announced
    let first = [path_bytes(&PATH), 2u32.to_be_bytes().to_vec(), b"abc".to_vec()].concat();
    assert_eq!(a.handle(&apdu(0xE0, 0x08, 0, 0, &first), &mut d), [0x6A, 0x80]);
    // refused
    let first = [path_bytes(&PATH), 3u32.to_be_bytes().to_vec(), b"abc".to_vec()].concat();
    assert_eq!(a.handle(&apdu(0xE0, 0x08, 0, 0, &first), &mut Dev { answers: vec![false], asked: vec![] }), [0x69, 0x85]);
}

#[test]
fn eip712_hashed() {
    let (domain, message) = ([1u8; 32], [2u8; 32]);
    let mut a = EthApp::new();
    let mut d = yes();
    let r = a.handle(&apdu(0xE0, 0x0C, 0, 0, &[path_bytes(&PATH), domain.to_vec(), message.to_vec()].concat()), &mut d);
    let r = ok(&r);
    let hash = keccak(&[&[0x19, 0x01], &domain, &message]);
    assert_eq!(recover(&hash, r[0] - 27, &r[1..]), ADDRESS);
    // the full implementation isn't supported: wallets fall back or say so
    assert_eq!(a.handle(&apdu(0xE0, 0x0C, 0, 1, &path_bytes(&PATH)), &mut d), [0x6D, 0x00]);
    assert_eq!(a.handle(&apdu(0xE0, 0x1A, 0, 0, b"x"), &mut d), [0x6D, 0x00]);
}

#[test]
fn configuration_and_other_commands() {
    let mut a = EthApp::new();
    let mut d = yes();
    assert_eq!(a.handle(&apdu(0xE0, 0x06, 0, 0, &[]), &mut d), [1, 1, 9, 18, 0x90, 0x00]);
    assert_eq!(a.handle(&[0xE0, 0x06, 0, 0], &mut d), [1, 1, 9, 18, 0x90, 0x00]);
    let r = a.handle(&apdu(0xB0, 0x01, 0, 0, &[]), &mut d);
    assert_eq!(ok(&r), b"\x01\x08Ethereum\x061.9.18\x01\x00");
    // clear-signing information is accepted (and ignored)
    for ins in [0x0A, 0x12, 0x14, 0x16, 0x22, 0x24, 0x26, 0x30, 0x32, 0x36, 0x3A] {
        assert_eq!(a.handle(&apdu(0xE0, ins, 0, 0, b"info"), &mut d), [0x90, 0x00]);
    }
    // the challenge; an EIP-7702 authorization (a signature, not information)
    assert_eq!(a.handle(&apdu(0xE0, 0x20, 0, 0, &[]), &mut d), [0x6D, 0x00]);
    let auth = [path_bytes(&PATH), vec![0, 9, 0, 1, 1, 1, 20], vec![0x11; 20]].concat();
    assert_eq!(a.handle(&apdu(0xE0, 0x34, 1, 0, &auth), &mut d), [0x6D, 0x00]);
    assert_eq!(a.handle(&apdu(0xE1, 0x02, 0, 0, &[]), &mut d), [0x6E, 0x00]);
    assert_eq!(a.handle(&[0xE0, 0x02, 0, 0, 5, 1], &mut d), [0x67, 0x00]);
    assert!(d.asked.is_empty());
}

#[test]
fn checksum_vectors() {
    // EIP-55's examples
    for a in ["5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "fB6916095ca1df60bB79Ce92cE3Ea74c37c5d359", "dbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB"] {
        let raw: [u8; 20] = hex(&a.to_lowercase()).try_into().unwrap();
        assert_eq!(checksummed(&raw), a);
    }
}

fn accounts(scheme: u8, first: u32, count: u8) -> Vec<u8> {
    tiffin_request(&[&[TIFFIN_ACCOUNTS, scheme][..], &first.to_le_bytes(), &[count]].concat(), &mut yes()).unwrap()
}

/// (number, path, address) records of a reply.
fn records(r: &[u8]) -> Vec<(u32, String, String)> {
    assert_eq!(r[0], 0);
    let (mut d, mut out) = (&r[1..], vec![]);
    while !d.is_empty() {
        let n = u32::from_le_bytes(d[..4].try_into().unwrap());
        let pl = d[4] as usize;
        let path = String::from_utf8(d[5..5 + pl].to_vec()).unwrap();
        let al = d[5 + pl] as usize;
        let addr = String::from_utf8(d[6 + pl..6 + pl + al].to_vec()).unwrap();
        out.push((n, path, addr));
        d = &d[6 + pl + al..];
    }
    out
}

#[test]
fn accounts_on_both_paths() {
    // "abandon ... about": the addresses every wallet shows (MetaMask's first three; Ledger
    // Live's account 0 is the same key, its account 1 is m/44'/60'/1'/0/0)
    let std = records(&accounts(2, 0, 3));
    assert_eq!(std[0], (0, "m/44'/60'/0'/0/0".into(), format!("0x{}", ADDRESS)));
    assert_eq!(std[1].2, "0x6Fac4D18c912343BF86fa7049364Dd4E424Ab9C0");
    assert_eq!(std[2].2, "0xb6716976A3ebe8D39aCEB04372f22Ff8e6802D7A");
    let live = records(&accounts(1, 0, 2));
    assert_eq!(live[0].2, std[0].2);
    assert_eq!(live[1].1, "m/44'/60'/1'/0/0");
    // each address is what "get address" gives for its path
    let mut app = EthApp::new();
    for (_, path, addr) in records(&accounts(1, 5, 2)).into_iter().chain(records(&accounts(2, 7, 1))) {
        let steps: Vec<u32> = path[2..].split('/').map(|s| s.strip_suffix('\'').map_or_else(|| s.parse().unwrap(), |h| h.parse::<u32>().unwrap() | H)).collect();
        let r = app.handle(&apdu(0xE0, 0x02, 0, 0, &path_bytes(&steps)), &mut yes());
        assert_eq!(&r[67..107], addr[2..].as_bytes(), "{}", path);
    }
}

#[test]
fn accounts_requests_are_checked() {
    assert_eq!(accounts(3, 0, 1), vec![1]);
    assert_eq!(accounts(1, 0, 0), vec![1]);
    assert_eq!(accounts(1, 0, MAX_ACCOUNTS + 1), vec![1]);
    assert_eq!(accounts(1, H - 1, 2), vec![1]);
    assert_eq!(records(&accounts(1, H - 1, 1)).len(), 1);
    assert_eq!(tiffin_request(&[TIFFIN_ACCOUNTS, 1, 0], &mut yes()), Some(vec![1]));
    // APDUs aren't Tiffin requests, and listing never asks for a touch
    assert_eq!(tiffin_request(&apdu(0xE0, 0x06, 0, 0, &[]), &mut yes()), None);
    let mut d = yes();
    tiffin_request(&[&[TIFFIN_ACCOUNTS, 2][..], &0u32.to_le_bytes(), &[2]].concat(), &mut d);
    assert!(d.asked.is_empty());
}
