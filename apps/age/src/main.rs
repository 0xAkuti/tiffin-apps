//! tiffin-age: an age X25519 identity held by the device's key service (Tiffin `docs/age.md`).
//!
//! The private key is the key service's X25519 key for this app and purpose `age`; it never
//! reaches this process. For each X25519 recipient stanza the app asks the key service for
//! the shared secret, derives age's wrap key and opens the stanza here, so the host only ever
//! gets the 16-byte file key.
//!
//! It also holds an age post-quantum identity (`mlkem768x25519`, age v1.3; `tiffin-age-pq`).
//! Its 32-byte seed is derived from the key service's X25519 key for purpose `age-pq` (an
//! agreement with a fixed point, then HKDF), so it is this app's on this device only, and the
//! device's recovery words bring it back. The seed and the keys made from it stay in this
//! process; the host gets the recipient and, per stanza, the 16-byte file key.
//!
//! Every file key is handed out only after a touch of the device (`user-presence`): a program
//! on the computer can't decrypt behind the owner's back, and a double tap refuses. The stanza
//! is opened first, so a touch is asked for only when the file really is for this device. A
//! hold of the touch pad instead of a tap opens a 5-minute window in which file keys need no
//! touch (for a folder of files); `tiffin lock` or a double tap while nothing waits ends it.
//!
//! The app is not a Xous server: its only input is frames from the host through the USB
//! router (`usb-frames`), so no other app can use it as a decryption oracle.

use std::sync::OnceLock;

use tiffin_age_api::{HOW_OPENED, HOW_TOUCH, HOW_WINDOW, PQ_PURPOSE, PURPOSE, Request, Status};
use tiffin_app::{App, Approval, HidError, KeyError};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use zeroize::Zeroize;

/// age v1 X25519 recipient type (age spec, "X25519 recipient stanza").
const X25519_INFO: &[u8] = b"age-encryption.org/v1/X25519";

/// age's X25519 unwrap with the shared secret computed by the key service.
fn unwrap(app: &App, recipient: &[u8; 32], share: &[u8; 32], body: &[u8; 32]) -> Result<[u8; 16], Status> {
    // the key service refuses low-order shares (all-zero shared secret), as age requires
    let shared = app.x25519_agree(PURPOSE, share).map_err(|e| match e {
        KeyError::BadInput => Status::BadInput,
        _ => Status::NoKey,
    })?;
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(share);
    salt[32..].copy_from_slice(recipient);
    let mut wrap_key = [0u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(Some(&salt), &shared[..])
        .expand(X25519_INFO, &mut wrap_key)
        .expect("32 bytes is a valid HKDF-SHA256 length");
    drop(shared);
    let mut file_key: [u8; 16] = body[..16].try_into().unwrap();
    let tag = Tag::clone_from_slice(&body[16..]);
    let opened = ChaCha20Poly1305::new(Key::from_slice(&wrap_key)).decrypt_in_place_detached(
        &Nonce::default(),
        &[],
        &mut file_key,
        &tag,
    );
    wrap_key.zeroize();
    match opened {
        Ok(()) => Ok(file_key),
        Err(_) => {
            file_key.zeroize();
            Err(Status::NotMine)
        }
    }
}

/// The point the post-quantum seed's agreement is made with: SHA-256 of
/// "tiffin.age.pq.seed-point.v1", top bit cleared. Any point works whose multiple only the key's
/// holder can compute; this one is fixed so the seed is always the same.
const PQ_SEED_POINT: [u8; 32] = [
    0x55, 0x48, 0xd4, 0x86, 0xdc, 0x2d, 0x0d, 0xbb, 0x92, 0x38, 0x45, 0x00, 0x9d, 0x3f, 0x8b, 0xa3, 0xc2, 0x24,
    0x53, 0xf5, 0xc5, 0xa9, 0x7f, 0xf5, 0xb1, 0xdf, 0x5f, 0xb3, 0x84, 0x0d, 0x84, 0x27,
];
const PQ_SEED_INFO: &[u8] = b"tiffin.age.pq.seed.v1";

/// The post-quantum identity, made once from the key service.
fn pq_identity(app: &App) -> Result<&'static tiffin_age_pq::Identity, Status> {
    static ID: OnceLock<tiffin_age_pq::Identity> = OnceLock::new();
    if let Some(id) = ID.get() {
        return Ok(id);
    }
    let shared = app.x25519_agree(PQ_PURPOSE, &PQ_SEED_POINT).map_err(|e| {
        log::warn!("no post-quantum seed from the key service: {:?}", e);
        Status::NoKey
    })?;
    let mut seed = [0u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(None, &shared[..]).expand(PQ_SEED_INFO, &mut seed).expect("32 bytes");
    drop(shared);
    let id = tiffin_age_pq::Identity::from_seed(&seed);
    seed.zeroize();
    Ok(ID.get_or_init(|| id))
}

/// How long a decryption waits for a touch.
const TOUCH_MS: u32 = 30_000;

/// The reply for an opened stanza: the file key, after a touch (or in an open touch window),
/// then how it was approved and the seconds left in the window.
fn after_touch(app: &App, mut key: [u8; 16]) -> Vec<u8> {
    log::info!("touch the Dabao to decrypt (hold for 5 minutes; double tap to refuse)");
    let out = match app.wait_for_touch_or_window(TOUCH_MS) {
        Ok(a) => {
            let (how, ms) = match a {
                Approval::Touch => (HOW_TOUCH, 0),
                Approval::Opened { ms_left } => (HOW_OPENED, ms_left),
                Approval::Window { ms_left } => (HOW_WINDOW, ms_left),
            };
            let secs = (ms / 1000).min(u16::MAX as u32) as u16;
            [&[Status::Ok as u8][..], &key, &[how], &secs.to_le_bytes()].concat()
        }
        Err(HidError::Refused) => vec![Status::Refused as u8],
        Err(e) => {
            log::info!("no touch for a decryption: {:?}", e);
            vec![Status::NoTouch as u8]
        }
    };
    key.zeroize();
    out
}

/// Answers one request: status byte, then the data.
fn handle(app: &App, payload: &[u8]) -> Vec<u8> {
    let recipient = match app.x25519_public(PURPOSE) {
        Ok(r) => r,
        Err(e) => {
            log::warn!("no age key from the key service: {:?}", e);
            return vec![Status::NoKey as u8];
        }
    };
    match Request::parse(payload) {
        // with this app's identity, so the host can pin it in USB router targets
        Some(Request::Recipient) => match app.identity() {
            Ok(id) if id.verified() => [&[Status::Ok as u8][..], &recipient, &id.identity].concat(),
            _ => vec![Status::NoKey as u8],
        },
        Some(Request::Unwrap { share, body }) => match unwrap(app, &recipient, &share, &body) {
            Ok(k) => after_touch(app, k),
            Err(s) => vec![s as u8],
        },
        Some(Request::PqRecipient) => match (pq_identity(app), app.identity()) {
            (Ok(pq), Ok(id)) if id.verified() => [&[Status::Ok as u8][..], &pq.public_key()[..], &id.identity].concat(),
            (Err(s), _) => vec![s as u8],
            _ => vec![Status::NoKey as u8],
        },
        Some(Request::PqUnwrap { enc, body }) => match pq_identity(app) {
            Ok(pq) => match pq.unwrap(enc, body) {
                Some(k) => after_touch(app, k),
                None => vec![Status::NotMine as u8],
            },
            Err(s) => vec![s as u8],
        },
        None => vec![Status::BadInput as u8],
    }
}

fn main() -> ! {
    let app = tiffin_app::init();
    app.serve(handle)
}
