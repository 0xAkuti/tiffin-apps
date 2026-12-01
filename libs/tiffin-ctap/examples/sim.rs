//! The FIDO app's CTAP stack on a computer, for tests with an independent client
//! (python-fido2, Tiffin `tests/fido`): 64-byte CTAPHID reports in on stdin, out on stdout.
//!
//!     sim DIR [PRESENCE_FILE]
//!
//! DIR keeps the device: its secret (the key service's, in software) and its records, so a
//! restart is the same device. PRESENCE_FILE says how the user answers a touch request:
//! `yes` (the default), `no` (times out at once) or `cancel`.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::Instant;

use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};
use tiffin_ctap::ctap2::{self, Authenticator, Up};
use tiffin_ctap::hid;
use tiffin_ctap::store::{Store, StoreError};

fn random() -> [u8; 32] {
    let mut b = [0u8; 32];
    std::fs::File::open("/dev/urandom").unwrap().read_exact(&mut b).unwrap();
    b
}

struct Keys([u8; 32]);

impl Keys {
    fn key(&self, input: &[u8; 32]) -> SigningKey {
        (0..=255u8).find_map(|c| SigningKey::from_slice(&Sha256::new().chain_update(self.0).chain_update(input).chain_update([c]).finalize()).ok()).unwrap()
    }
}

impl ctap2::Keys for Keys {
    fn random(&mut self) -> Option<[u8; 32]> { Some(random()) }
    fn public(&mut self, input: &[u8; 32]) -> Option<[u8; 64]> {
        Some(self.key(input).verifying_key().to_encoded_point(false).as_bytes()[1..].try_into().unwrap())
    }
    fn sign(&mut self, input: &[u8; 32], digest: &[u8; 32]) -> Option<[u8; 64]> {
        let s: Signature = self.key(input).sign_prehash(digest).ok()?;
        Some(s.to_bytes().into())
    }
    fn hmac_seed(&mut self) -> Option<zeroize::Zeroizing<[u8; 32]>> {
        Some(zeroize::Zeroizing::new(Sha256::new().chain_update(b"hmac").chain_update(self.0).finalize().into()))
    }
}

struct User {
    presence: Option<PathBuf>,
    start: Instant,
}

impl ctap2::User for User {
    fn presence(&mut self) -> Up {
        let say = self.presence.as_ref().and_then(|p| std::fs::read_to_string(p).ok()).unwrap_or_default();
        match say.trim() {
            "no" => Up::Timeout,
            "cancel" => Up::Cancelled,
            _ => Up::Yes,
        }
    }
    fn now_ms(&self) -> u64 { self.start.elapsed().as_millis() as u64 }
}

/// Records as files (`DIR/rec-N`), at most `CAPACITY` (like the device's share).
struct Files(PathBuf);
const CAPACITY: usize = 48;

impl Files {
    fn path(&self, id: u16) -> PathBuf { self.0.join(format!("rec-{id}")) }
}

impl Store for Files {
    fn read(&mut self, id: u16) -> Result<Option<Vec<u8>>, StoreError> { Ok(std::fs::read(self.path(id)).ok()) }
    fn write(&mut self, id: u16, data: &[u8]) -> Result<(), StoreError> {
        if !self.path(id).exists() && self.list()?.len() >= CAPACITY {
            return Err(StoreError::Full);
        }
        let tmp = self.0.join("tmp");
        std::fs::write(&tmp, data).map_err(|_| StoreError::Failed)?;
        std::fs::rename(&tmp, self.path(id)).map_err(|_| StoreError::Failed)
    }
    fn delete(&mut self, id: u16) -> Result<(), StoreError> {
        std::fs::remove_file(self.path(id)).ok();
        Ok(())
    }
    fn list(&mut self) -> Result<Vec<u16>, StoreError> {
        let mut ids: Vec<u16> = std::fs::read_dir(&self.0)
            .map_err(|_| StoreError::Failed)?
            .filter_map(|e| e.ok()?.file_name().to_str()?.strip_prefix("rec-")?.parse().ok())
            .collect();
        ids.sort();
        Ok(ids)
    }
    fn room(&mut self) -> usize { CAPACITY.saturating_sub(self.list().map_or(CAPACITY, |l| l.len())) }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = PathBuf::from(args.get(1).expect("usage: sim DIR [PRESENCE_FILE]"));
    std::fs::create_dir_all(&dir).unwrap();
    let secret_path = dir.join("secret");
    let secret: [u8; 32] = match std::fs::read(&secret_path) {
        Ok(b) => b.try_into().expect("bad secret file"),
        Err(_) => {
            let s = random();
            std::fs::write(&secret_path, s).unwrap();
            s
        }
    };
    let mut keys = Keys(secret);
    let mut user = User { presence: args.get(2).map(PathBuf::from), start: Instant::now() };
    let mut store = Files(dir);
    let mut auth = Authenticator::new();
    let mut h = hid::Hid::new();
    let (mut input, mut output) = (std::io::stdin().lock(), std::io::stdout().lock());
    let mut r = [0u8; hid::REPORT];
    while input.read_exact(&mut r).is_ok() {
        let out = match h.push(&r) {
            hid::Event::None => Vec::new(),
            hid::Event::Reply(reports) => reports,
            hid::Event::Cbor { cid, data } => hid::packets(cid, hid::CMD_CBOR, &auth.handle(&data, &mut keys, &mut user, &mut store)),
        };
        for p in out {
            output.write_all(&p).unwrap();
        }
        output.flush().unwrap();
    }
}
