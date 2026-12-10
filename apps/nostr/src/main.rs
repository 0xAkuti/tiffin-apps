//! tiffin-nostr: the recovery phrase's Nostr key (NIP-06) on the Dabao (Tiffin `docs/nostr.md`).
//!
//! Nostr clients reach it through the computer: the web app's remote signer (NIP-46) or
//! `tiffin nostr`. The key is `m/44'/1237'/0'/0/0` below the branch the key service gives this
//! app (`wallets`), so it is the key every NIP-06 Nostr app makes from the same phrase. It
//! stays in this process.
//!
//! Frames (USB router, app id `io.github.0xakuti.tiffin.nostr`): op u8 and data in, status u8
//! and data out; the table is `tiffin_nostr_core::handle`'s. Signing an event, encrypting and
//! decrypting wait for a touch; a hold unlocks the app for 5 minutes (a client's likes, follows
//! and relay logins then need no touch each), `tiffin lock` or a touch of PC1 locks it again.

use std::sync::OnceLock;

use tiffin_app::{h, App, Approval, Curve, HidError};
use tiffin_nostr_core::{Approved, Device, NotApproved, Op};

/// How long a request waits for a touch.
const TOUCH_MS: u32 = 30_000;

struct DeviceSide<'a>(&'a App);

impl Device for DeviceSide<'_> {
    fn key(&mut self) -> Option<tiffin_nostr_core::SigningKey> {
        static KEY: OnceLock<tiffin_nostr_core::SigningKey> = OnceLock::new();
        if let Some(k) = KEY.get() {
            return Some(k.clone());
        }
        let branch = self
            .0
            .wallet_node(Curve::Secp256k1, &[h(44), h(tiffin_nostr_core::COIN)])
            .map_err(|e| log::warn!("no Nostr branch from the key service: {:?}", e))
            .ok()?;
        let k = tiffin_nostr_core::key_from_branch(&branch)?;
        Some(KEY.get_or_init(|| k).clone())
    }

    fn approve(&mut self, what: Op) -> Result<Approved, NotApproved> {
        log::info!("touch the Dabao to approve: {:?} (hold 2 s: no more touches for 5 minutes)", what);
        let secs = |ms: u32| (ms / 1000).min(u16::MAX as u32) as u16;
        match self.0.wait_for_touch_or_window(TOUCH_MS) {
            Ok(Approval::Touch) => Ok(Approved::Tap),
            Ok(Approval::Opened { ms_left }) => Ok(Approved::Opened { secs: secs(ms_left) }),
            Ok(Approval::Window { ms_left }) => Ok(Approved::Window { secs: secs(ms_left) }),
            Err(HidError::Busy) => Err(NotApproved::Busy),
            Err(HidError::Refused) => Err(NotApproved::Refused),
            Err(e) => {
                log::info!("no touch: {:?}", e);
                Err(NotApproved::NoTouch)
            }
        }
    }

    fn random(&mut self) -> Option<[u8; 32]> { self.0.random().ok() }
}

fn main() -> ! {
    let app = tiffin_app::init();
    app.serve(|app, request| tiffin_nostr_core::handle(request, &mut DeviceSide(app)))
}
