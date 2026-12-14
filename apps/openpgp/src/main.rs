//! tiffin-openpgp: an OpenPGP card (version 3.4) on the Dabao's smart card reader, for GnuPG
//! and everything that speaks to OpenPGP cards (`docs/openpgp.md`). The card itself is
//! `tiffin-openpgp-card`; this app gives it the device.
//!
//! - Keys: Ed25519 for signing and authentication (ssh through gpg-agent), Curve25519 for
//!   decryption, made on the card (`gpg --card-edit`, `generate`). Each key's seed comes from the
//!   key service's X25519 key for purpose `openpgp` (an agreement with a fixed point, then HKDF
//!   with the key's slot and generation): this app's on this device only, and the device's
//!   recovery words bring the keys back. Seeds stay in this process.
//! - Every signature, decryption and authentication waits for a touch of the Dabao. A hold
//!   instead of a tap opens a 5-minute window for a batch (`tiffin lock` ends it).
//! - The app's page in the web app reaches the same card through Tiffin's own channel
//!   (`usb-frames`: `[1, APDU…]` in, the response APDU out), in a session of its own: a PIN
//!   given there unlocks nothing for the reader, and the other way round.
//! - PINs, fingerprints and cardholder data are sealed records of this app.

use std::sync::Mutex;

use tiffin_app::App;
use tiffin_openpgp_card::{Card, Channel, Platform, Use};
use zeroize::Zeroizing;

const PURPOSE: &str = "openpgp";
/// A fixed point on Curve25519 to agree with: the shared secret is a secret only this app on
/// this device can make.
const SEED_POINT: [u8; 32] = [
    0xbd, 0x51, 0xda, 0x20, 0x96, 0xe5, 0x18, 0xaf, 0x72, 0xb3, 0x9d, 0x06, 0x95, 0x67, 0x53, 0x65, 0x93, 0xec, 0x83, 0x42,
    0x81, 0x3c, 0x01, 0xb0, 0x2f, 0x7d, 0x6c, 0xb5, 0x83, 0x5e, 0x11, 0x00,
];
/// How long a use waits for a touch (the reader asks the computer for more time meanwhile).
const TOUCH_MS: u32 = 30_000;

struct Device {
    app: &'static App,
    /// The agreement all seeds come from, once the key service gave it.
    root: Option<Zeroizing<[u8; 32]>>,
}

impl Platform for Device {
    fn seed(&mut self, label: &str) -> Option<Zeroizing<[u8; 32]>> {
        if self.root.is_none() {
            let shared = self.app.x25519_agree(PURPOSE, &SEED_POINT).map_err(|e| log::warn!("no key from the key service: {:?}", e)).ok()?;
            self.root = Some(shared);
        }
        let root = self.root.as_ref()?;
        let mut seed = Zeroizing::new([0u8; 32]);
        let info = [&b"tiffin.openpgp.v1."[..], label.as_bytes()].concat();
        hkdf::Hkdf::<sha2::Sha256>::new(None, &root[..]).expand(&info, &mut seed[..]).ok()?;
        Some(seed)
    }

    fn random(&mut self) -> Option<[u8; 32]> { self.app.random().map_err(|e| log::warn!("no random bytes: {:?}", e)).ok() }

    fn read(&mut self, id: u16) -> Option<Vec<u8>> {
        match self.app.data_read(id) {
            Ok(r) => r.map(|d| d.to_vec()),
            Err(e) => {
                log::warn!("record {} not read: {:?}", id, e);
                None
            }
        }
    }

    fn write(&mut self, id: u16, data: &[u8]) -> bool {
        self.app.data_write(id, data).map_err(|e| log::warn!("record {} not written: {:?}", id, e)).is_ok()
    }

    fn delete(&mut self, id: u16) { self.app.data_delete(id).ok(); }

    fn touch(&mut self, what: Use) -> bool {
        match self.app.wait_for_touch_or_window(TOUCH_MS) {
            Ok(_) => true,
            Err(e) => {
                log::info!("no touch to {:?}: {:?}", what, e);
                false
            }
        }
    }
}

/// A frame with a command APDU for the card: `[OP_APDU, APDU…]`.
const OP_APDU: u8 = 1;
/// The frames thread's stack: the card signs and hashes there.
const STACK: usize = 32 * 1024;

type Shared = Mutex<Card<Device>>;

/// The response APDU to a frame's command, in the frames channel's session; nothing for
/// anything else.
fn frame(card: &Shared, request: &[u8]) -> Vec<u8> {
    match request {
        [OP_APDU, apdu @ ..] if !apdu.is_empty() => card.lock().unwrap_or_else(|e| e.into_inner()).apdu_on(Channel::Frames, apdu),
        _ => Vec::new(),
    }
}

fn main() -> ! {
    let app: &'static App = Box::leak(Box::new(tiffin_app::init()));
    let card: &'static Shared = Box::leak(Box::new(Mutex::new(Card::new(Device { app, root: None }))));
    std::thread::Builder::new()
        .stack_size(STACK)
        .spawn(move || app.serve(move |_, request| frame(card, request)))
        .map_err(|e| log::warn!("no frames thread: {:?}", e))
        .ok();
    loop {
        let apdu = match app.apdu_recv(u32::MAX) {
            Ok(a) => a,
            Err(e) => {
                log::warn!("no APDU: {:?}", e);
                std::thread::sleep(std::time::Duration::from_secs(5));
                continue;
            }
        };
        let response = card.lock().unwrap_or_else(|e| e.into_inner()).apdu(apdu.data());
        if let Err(e) = app.apdu_reply(&response) {
            log::info!("response not sent: {:?}", e);
        }
    }
}
