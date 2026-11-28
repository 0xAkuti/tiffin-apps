//! tiffin-age: an age X25519 identity held by the device's key service (Tiffin `docs/age.md`).
//!
//! The private key is the key service's X25519 key for this app and purpose `age`; it never
//! reaches this process. For each X25519 recipient stanza the app asks the key service for
//! the shared secret, derives age's wrap key and opens the stanza here, so the host only ever
//! gets the 16-byte file key.
//!
//! The app is not a Xous server: its only input is frames from the host through the USB
//! router (`usb-frames`), so no other app can use it as a decryption oracle.

use tiffin_age_api::{PURPOSE, Request, Status};
use tiffin_app::{App, KeyError};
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
            Ok(mut k) => {
                let out = [&[Status::Ok as u8][..], &k].concat();
                k.zeroize();
                out
            }
            Err(s) => vec![s as u8],
        },
        None => vec![Status::BadInput as u8],
    }
}

fn main() -> ! {
    let app = tiffin_app::init();
    app.serve(handle)
}
