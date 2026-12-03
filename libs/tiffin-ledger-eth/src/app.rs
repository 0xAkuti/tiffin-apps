//! The Ethereum app's APDUs, as Ledger's app-ethereum answers them (its `doc/apdu.md`), for
//! wallets that support a Ledger: MetaMask, Rabby, Ambire, Frame, Foundry's `--ledger`.
//!
//! | CLA INS | Command | Here |
//! | --- | --- | --- |
//! | B0 01 | app name and version (the device OS answers this on a Ledger) | "Ethereum", [`VERSION`] |
//! | E0 02 | address of a BIP 32 path (P1 01: confirm on the device) | P1 01 asks for a touch |
//! | E0 04 | sign a transaction, RLP in chunks (P1 00 first, 80 more) | a touch, then v r s |
//! | E0 06 | app configuration | blind signing on, [`VERSION`] |
//! | E0 08 | sign a personal message, in chunks | a touch, then v r s |
//! | E0 0C P2 00 | sign EIP-712 from the domain and message hashes | a touch, then v r s |
//! | E0 0A 12 14 16 22-32 36-3A | information for clear signing (tokens, plugins, names, networks, Safe accounts) | accepted, ignored |
//! | others | full EIP-712 (1A 1C 1E), challenge (20), EIP-7702 authorization (34), ETH2, privacy | `6D00` (not supported) |
//!
//! Signatures are RFC 6979 and low-s, `v` as Ledger encodes it: typed transactions the parity,
//! legacy ones `chainId * 2 + 35 + parity` truncated to a byte (ledgerjs restores it), or 27 +
//! parity without a chain id; messages 27 + parity. A refusal (PC1) or no touch answers
//! `6985`, which wallets show as "rejected on the device".

use k256::ecdsa::SigningKey;
use sha3::{Digest, Keccak256};
use zeroize::Zeroizing;

use crate::{bip32, keccak, rlp};

/// The app version reported. Below 1.9.19, so wallets sign typed data with the hashed EIP-712
/// command instead of streaming the whole message (which this app doesn't parse).
pub const VERSION: [u8; 3] = [1, 9, 18];
const VERSION_TEXT: &[u8] = b"1.9.18";

pub const SW_OK: u16 = 0x9000;
pub const SW_DENIED: u16 = 0x6985;
pub const SW_BAD_DATA: u16 = 0x6A80;
pub const SW_WRONG_LENGTH: u16 = 0x6700;
pub const SW_WRONG_P1P2: u16 = 0x6B00;
pub const SW_NO_INS: u16 = 0x6D00;
pub const SW_NO_CLA: u16 = 0x6E00;

/// What the owner is asked to approve with a touch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ask {
    Address,
    Transaction,
    Message,
    TypedData,
}

/// `m/44'/60'`: the branch the device gives the app (`wallet-eth`), as a Ledger's Ethereum app
/// is limited to it.
pub const BRANCH: [u32; 2] = [44 | bip32::HARDENED, 60 | bip32::HARDENED];

/// The device, as the protocol sees it.
pub trait Device {
    /// The BIP 32 node `m/44'/60'` (key || chain code) of the device's seed: the Ethereum branch
    /// every wallet uses with the same recovery phrase. Paths outside it are refused.
    fn branch(&mut self) -> Option<Zeroizing<[u8; 64]>>;
    /// Waits for the owner's touch: true to go ahead (false: refused or nobody touched).
    fn approve(&mut self, ask: Ask) -> bool;
}

/// A signing flow's state. Transactions and messages are hashed as their chunks arrive, so
/// their size takes no memory (contract creation code can be 48 KiB).
enum Pending {
    Tx { path: Vec<u32>, rlp: rlp::TxReader, hash: Keccak256 },
    /// `left`: message bytes still to come.
    Message { path: Vec<u32>, left: usize, hash: Keccak256 },
}

/// One transport's state (a signing flow spans several APDUs).
#[derive(Default)]
pub struct EthApp {
    pending: Option<Pending>,
}

fn sw(data: &[u8], code: u16) -> Vec<u8> { [data, &code.to_be_bytes()].concat() }

fn status(code: u16) -> Vec<u8> { code.to_be_bytes().to_vec() }

/// The path at the start of `d` (count, then 4 bytes each) and the rest.
fn path(d: &[u8]) -> Option<(Vec<u32>, &[u8])> {
    let (&n, rest) = d.split_first()?;
    let n = n as usize;
    if n > bip32::MAX_DEPTH || rest.len() < 4 * n {
        return None;
    }
    let p = rest[..4 * n].chunks(4).map(|c| u32::from_be_bytes(c.try_into().unwrap())).collect();
    Some((p, &rest[4 * n..]))
}

/// EIP-55 checksummed hex of an address, without 0x.
pub fn checksummed(addr: &[u8; 20]) -> String {
    let lower: String = addr.iter().map(|b| format!("{:02x}", b)).collect();
    let h = keccak(&[lower.as_bytes()]);
    lower
        .chars()
        .enumerate()
        .map(|(i, ch)| {
            let nibble = (h[i / 2] >> if i % 2 == 0 { 4 } else { 0 }) & 0xf;
            if nibble >= 8 { ch.to_ascii_uppercase() } else { ch }
        })
        .collect()
}

/// (uncompressed public key, address) of a key.
pub fn address_of(key: &SigningKey) -> ([u8; 65], [u8; 20]) {
    let point = key.verifying_key().to_encoded_point(false);
    let public: [u8; 65] = point.as_bytes().try_into().unwrap();
    let addr: [u8; 20] = keccak(&[&public[1..]])[12..].try_into().unwrap();
    (public, addr)
}

/// Tiffin's own requests on the frames transport (not Ledger's protocol): a first byte no APDU
/// starts with. Answered with a status byte (0 ok, 1 bad request, 3 no key) and data, as the
/// `tiffin eth` commands read them (Tiffin `docs/eth.md`).
pub const TIFFIN_ACCOUNTS: u8 = 0x01;
/// Accounts listed per request: each takes three BIP 32 steps' worth of point multiplications.
pub const MAX_ACCOUNTS: u8 = 10;

/// Where a wallet puts account `n` (the two schemes wallets offer for a Ledger).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// Ledger Live: `m/44'/60'/n'/0/0`.
    LedgerLive = 1,
    /// BIP 44 as MetaMask and most software wallets: `m/44'/60'/0'/0/n`.
    Standard = 2,
}

impl Scheme {
    pub fn path(self, n: u32) -> [u32; 5] {
        let h = bip32::HARDENED;
        match self {
            Scheme::LedgerLive => [44 | h, 60 | h, n | h, 0, 0],
            Scheme::Standard => [44 | h, 60 | h, h, 0, n],
        }
    }
    pub fn path_text(self, n: u32) -> String {
        match self {
            Scheme::LedgerLive => format!("m/44'/60'/{}'/0/0", n),
            Scheme::Standard => format!("m/44'/60'/0'/0/{}", n),
        }
    }
}

/// Answers a Tiffin request, or None for anything else (an APDU, for [`EthApp::handle`]).
///
/// | Request | Reply on ok |
/// | --- | --- |
/// | `01` scheme u8 (1 Ledger Live, 2 standard), first u32le (below 2^31), count u8 (1-10) | for each account: number u32le, path (str8), address (str8, `0x` and EIP-55) |
///
/// Listing shows addresses only, so it needs no touch (as a Ledger's "get address" without
/// showing it on its screen).
pub fn tiffin_request(request: &[u8], dev: &mut impl Device) -> Option<Vec<u8>> {
    let (&op, data) = request.split_first()?;
    if op != TIFFIN_ACCOUNTS {
        return None;
    }
    let bad = Some(vec![1u8]);
    if data.len() != 6 {
        return bad;
    }
    let scheme = match data[0] {
        1 => Scheme::LedgerLive,
        2 => Scheme::Standard,
        _ => return bad,
    };
    let first = u32::from_le_bytes(data[1..5].try_into().unwrap());
    let count = data[5];
    if count == 0 || count > MAX_ACCOUNTS || first.checked_add(count as u32 - 1).map_or(true, |l| l >= bip32::HARDENED) {
        return bad;
    }
    let Some(branch) = dev.branch() else { return Some(vec![3]) };
    // the steps all accounts share, once: Ledger Live's none, standard's 0'/0
    let shared: &[u32] = match scheme {
        Scheme::LedgerLive => &[],
        Scheme::Standard => &[bip32::HARDENED, 0],
    };
    let Some((pk, pc)) = bip32::below(&branch[..32], &branch[32..], shared) else { return Some(vec![3]) };
    let pk = Zeroizing::new(pk.to_bytes());
    let mut out = vec![0u8];
    for n in first..first + count as u32 {
        let rest = &scheme.path(n)[BRANCH.len() + shared.len()..];
        let Some((k, _)) = bip32::below(&pk[..], &pc[..], rest) else { return Some(vec![3]) };
        let (_, addr) = address_of(&SigningKey::from(k));
        let (path, address) = (scheme.path_text(n), format!("0x{}", checksummed(&addr)));
        out.extend_from_slice(&n.to_le_bytes());
        out.push(path.len() as u8);
        out.extend_from_slice(path.as_bytes());
        out.push(address.len() as u8);
        out.extend_from_slice(address.as_bytes());
    }
    Some(out)
}

impl EthApp {
    pub fn new() -> Self { Self::default() }

    /// The key and chain code at `path`, which must be inside the branch (`BRANCH`).
    fn node(dev: &mut impl Device, path: &[u32]) -> Option<(k256::SecretKey, Zeroizing<[u8; 32]>)> {
        if path.len() < BRANCH.len() || path[..BRANCH.len()] != BRANCH {
            return None;
        }
        let branch = dev.branch()?;
        bip32::below(&branch[..32], &branch[32..], &path[BRANCH.len()..])
    }

    fn key(dev: &mut impl Device, path: &[u32]) -> Option<SigningKey> { Self::node(dev, path).map(|(k, _)| SigningKey::from(k)) }

    /// (r || s, recovery id) of a hash, with the key at `path`.
    fn sign(dev: &mut impl Device, path: &[u32], hash: &[u8; 32]) -> Option<([u8; 64], u8)> {
        let key = Self::key(dev, path)?;
        let (sig, rec) = key.sign_prehash_recoverable(hash).ok()?;
        Some((sig.to_bytes().into(), rec.to_byte()))
    }

    /// Answers one APDU: response data, then the status word.
    pub fn handle(&mut self, apdu: &[u8], dev: &mut impl Device) -> Vec<u8> {
        if apdu.len() < 4 {
            return status(SW_WRONG_LENGTH);
        }
        let (cla, ins, p1, p2) = (apdu[0], apdu[1], apdu[2], apdu[3]);
        let data = match apdu.get(4) {
            None => &[][..],
            Some(&lc) if apdu.len() == 5 + lc as usize => &apdu[5..],
            Some(_) => return status(SW_WRONG_LENGTH),
        };
        match (cla, ins) {
            (0xB0, 0x01) => {
                let name = b"Ethereum";
                let mut out = vec![1, name.len() as u8];
                out.extend_from_slice(name);
                out.push(VERSION_TEXT.len() as u8);
                out.extend_from_slice(VERSION_TEXT);
                out.extend_from_slice(&[1, 0]);
                sw(&out, SW_OK)
            }
            (0xB0, _) => status(SW_NO_INS),
            (0xE0, 0x02) => self.get_address(p1, p2, data, dev),
            (0xE0, 0x04) => self.sign_tx(p1, p2, data, dev),
            (0xE0, 0x06) => sw(&[0x01, VERSION[0], VERSION[1], VERSION[2]], SW_OK),
            (0xE0, 0x08) => self.sign_message(p1, p2, data, dev),
            (0xE0, 0x0C) => self.sign_eip712_hashed(p1, p2, data, dev),
            // clear-signing information: nothing to show it on (0x34 signs an EIP-7702
            // authorization, which isn't supported)
            (0xE0, 0x0A | 0x12 | 0x14 | 0x16 | 0x22..=0x32 | 0x36..=0x3A) => status(SW_OK),
            (0xE0, _) => status(SW_NO_INS),
            _ => status(SW_NO_CLA),
        }
    }

    fn get_address(&mut self, p1: u8, p2: u8, data: &[u8], dev: &mut impl Device) -> Vec<u8> {
        if p1 > 1 || p2 > 1 {
            return status(SW_WRONG_P1P2);
        }
        let Some((path, rest)) = path(data) else { return status(SW_BAD_DATA) };
        // an optional chain id (8 bytes) selects the checksum scheme on a Ledger; EIP-55 here
        if !(rest.is_empty() || rest.len() == 8) {
            return status(SW_BAD_DATA);
        }
        let Some((key, chain)) = Self::node(dev, &path) else { return status(SW_BAD_DATA) };
        let (public, addr) = address_of(&SigningKey::from(key));
        if p1 == 1 && !dev.approve(Ask::Address) {
            return status(SW_DENIED);
        }
        let mut out = vec![65];
        out.extend_from_slice(&public);
        out.push(40);
        out.extend_from_slice(checksummed(&addr).as_bytes());
        if p2 == 1 {
            out.extend_from_slice(&chain[..]);
        }
        sw(&out, SW_OK)
    }

    fn sign_tx(&mut self, p1: u8, p2: u8, data: &[u8], dev: &mut impl Device) -> Vec<u8> {
        // P2 01/02 (store, then start) belong to the generic clear-signing flow (app 1.13+)
        if p2 != 0 {
            return status(SW_WRONG_P1P2);
        }
        let chunk = match p1 {
            0x00 => {
                let Some((path, rest)) = path(data) else {
                    self.pending = None;
                    return status(SW_BAD_DATA);
                };
                self.pending = Some(Pending::Tx { path, rlp: rlp::TxReader::default(), hash: Keccak256::new() });
                rest
            }
            0x80 if matches!(self.pending, Some(Pending::Tx { .. })) => data,
            0x80 => return status(SW_DENIED),
            _ => return status(SW_WRONG_P1P2),
        };
        let Some(Pending::Tx { rlp, hash, .. }) = self.pending.as_mut() else { unreachable!() };
        let info = match rlp.push(chunk) {
            Err(()) => {
                self.pending = None;
                return status(SW_BAD_DATA);
            }
            Ok(None) => {
                hash.update(chunk);
                return status(SW_OK);
            }
            Ok(Some(info)) => info,
        };
        hash.update(chunk);
        let Some(Pending::Tx { path, hash, .. }) = self.pending.take() else { unreachable!() };
        if !dev.approve(Ask::Transaction) {
            return status(SW_DENIED);
        }
        let hash: [u8; 32] = hash.finalize().into();
        let Some((rs, rec)) = Self::sign(dev, &path, &hash) else { return status(SW_BAD_DATA) };
        let parity = rec & 1;
        let v = match (info.ty, info.chain_id) {
            (Some(_), _) => parity,
            // legacy, EIP-155: Ledger takes the chain id's first (at most) four bytes and keeps
            // the low byte of chainId * 2 + 35
            (None, Some(c)) => ((c * 2 + 35) as u8).wrapping_add(parity),
            (None, None) => 27 + parity,
        };
        sw(&[&[v][..], &rs].concat(), SW_OK)
    }

    fn sign_message(&mut self, p1: u8, p2: u8, data: &[u8], dev: &mut impl Device) -> Vec<u8> {
        if p2 != 0 {
            return status(SW_WRONG_P1P2);
        }
        let chunk = match p1 {
            0x00 => {
                let Some((path, rest)) = path(data) else {
                    self.pending = None;
                    return status(SW_BAD_DATA);
                };
                if rest.len() < 4 {
                    self.pending = None;
                    return status(SW_BAD_DATA);
                }
                let len = u32::from_be_bytes(rest[..4].try_into().unwrap());
                let mut hash = Keccak256::new();
                hash.update(format!("\x19Ethereum Signed Message:\n{}", len).as_bytes());
                self.pending = Some(Pending::Message { path, left: len as usize, hash });
                &rest[4..]
            }
            0x80 if matches!(self.pending, Some(Pending::Message { .. })) => data,
            0x80 => return status(SW_DENIED),
            _ => return status(SW_WRONG_P1P2),
        };
        let Some(Pending::Message { left, hash, .. }) = self.pending.as_mut() else { unreachable!() };
        if chunk.len() > *left {
            self.pending = None;
            return status(SW_BAD_DATA);
        }
        hash.update(chunk);
        *left -= chunk.len();
        if *left > 0 {
            return status(SW_OK);
        }
        let Some(Pending::Message { path, hash, .. }) = self.pending.take() else { unreachable!() };
        if !dev.approve(Ask::Message) {
            return status(SW_DENIED);
        }
        let hash: [u8; 32] = hash.finalize().into();
        let Some((rs, rec)) = Self::sign(dev, &path, &hash) else { return status(SW_BAD_DATA) };
        sw(&[&[27 + (rec & 1)][..], &rs].concat(), SW_OK)
    }

    fn sign_eip712_hashed(&mut self, p1: u8, p2: u8, data: &[u8], dev: &mut impl Device) -> Vec<u8> {
        self.pending = None;
        match (p1, p2) {
            (0, 0) => {}
            // the full implementations stream the message; this app doesn't parse it
            (0, 1 | 2) => return status(SW_NO_INS),
            _ => return status(SW_WRONG_P1P2),
        }
        let Some((path, rest)) = path(data) else { return status(SW_BAD_DATA) };
        if rest.len() != 64 {
            return status(SW_BAD_DATA);
        }
        if !dev.approve(Ask::TypedData) {
            return status(SW_DENIED);
        }
        let hash = keccak(&[&[0x19, 0x01], rest]);
        let Some((rs, rec)) = Self::sign(dev, &path, &hash) else { return status(SW_BAD_DATA) };
        sw(&[&[27 + (rec & 1)][..], &rs].concat(), SW_OK)
    }
}

#[cfg(test)]
mod tests;
