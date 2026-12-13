//! tiffin-fido: a FIDO2 security key with passkeys (Tiffin `docs/fido.md`).
//!
//! Browsers reach it on the FIDO HID interface (WebAuthn, CTAP2 over CTAPHID). Each credential's
//! P-256 key is derived in the key service for this app and never leaves it (`tiffin-ctap`
//! explains the credential ids). Registering and signing in need a touch of the PB1 pin (or a
//! press of PROG; on a Dabao that disconnects USB until it is released, and the browser repeats
//! its request when the device is back: usb-bao1x `presence.rs` approves that one repeat).
//!
//! The `hmac-secret` extension (disk unlock, password databases, WebAuthn `prf`) needs one more
//! secret: a seed derived once per run from the key service's X25519 key for purpose
//! `fido-hmac` (an agreement with a fixed point, then HKDF), so it is this app's on this device,
//! the same at every start, and the recovery words bring it back. `tiffin-ctap` derives each
//! credential's CredRandom from it. The seed stays in this process.

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use tiffin_app::{App, HidError};
use tiffin_ctap::store::{Store, StoreError};
use tiffin_ctap::{ctap2, hid};
use zeroize::Zeroizing;

const PURPOSE: &str = "fido";
const HMAC_PURPOSE: &str = "fido-hmac";
/// SHA-256 of "tiffin.fido.hmac-secret.seed-point.v1", top bit cleared: only the holder of the
/// key service's `fido-hmac` key can compute the agreement with it.
const HMAC_SEED_POINT: [u8; 32] = [
    0xc7, 0x4a, 0x0b, 0xe2, 0x10, 0xe4, 0xf2, 0x9f, 0x26, 0x11, 0x33, 0x86, 0xbe, 0xd9, 0x3a, 0x89, 0xfb, 0x53,
    0x9b, 0x71, 0xd2, 0xa0, 0x7f, 0x88, 0xfb, 0x98, 0xc6, 0x7a, 0xda, 0x30, 0x6c, 0x4f,
];
const HMAC_SEED_INFO: &[u8] = b"tiffin.fido.hmac-secret.seed.v1";
/// How long a request waits for a press.
const PRESENCE_TIMEOUT: Duration = Duration::from_secs(30);
/// Keepalive interval while waiting (CTAP: every 100 ms).
const KEEPALIVE_MS: u32 = 100;
/// The host has this long between the reports of one message.
const MSG_TIMEOUT_MS: u32 = 500;

struct DeviceKeys<'a>(&'a App);

impl ctap2::Keys for DeviceKeys<'_> {
    fn random(&mut self) -> Option<[u8; 32]> { self.0.random().ok() }

    fn public(&mut self, input: &[u8; 32]) -> Option<[u8; 64]> { self.0.p256_public(PURPOSE, input).ok() }

    fn sign(&mut self, input: &[u8; 32], digest: &[u8; 32]) -> Option<[u8; 64]> {
        self.0.p256_sign(PURPOSE, input, digest).ok()
    }

    fn hmac_seed(&mut self) -> Option<Zeroizing<[u8; 32]>> {
        static SEED: OnceLock<Zeroizing<[u8; 32]>> = OnceLock::new();
        if let Some(s) = SEED.get() {
            return Some(s.clone());
        }
        let shared = self
            .0
            .x25519_agree(HMAC_PURPOSE, &HMAC_SEED_POINT)
            .map_err(|e| log::warn!("no hmac-secret seed from the key service: {:?}", e))
            .ok()?;
        let mut seed = Zeroizing::new([0u8; 32]);
        hkdf::Hkdf::<sha2::Sha256>::new(None, &shared[..]).expand(HMAC_SEED_INFO, &mut seed[..]).expect("32 bytes");
        Some(SEED.get_or_init(|| seed).clone())
    }
}

/// The app's sealed records on the device (passkeys, the PIN).
struct DeviceStore<'a>(&'a App);

fn store_error(e: tiffin_app::DataError) -> StoreError {
    log::warn!("app data: {:?}", e);
    match e {
        tiffin_app::DataError::Full => StoreError::Full,
        _ => StoreError::Failed,
    }
}

impl Store for DeviceStore<'_> {
    fn read(&mut self, id: u16) -> Result<Option<Vec<u8>>, StoreError> {
        self.0.data_read(id).map(|d| d.map(|d| d.to_vec())).map_err(store_error)
    }
    fn write(&mut self, id: u16, data: &[u8]) -> Result<(), StoreError> { self.0.data_write(id, data).map_err(store_error) }
    fn delete(&mut self, id: u16) -> Result<(), StoreError> {
        match self.0.data_delete(id) {
            Ok(()) | Err(tiffin_app::DataError::NotFound) => Ok(()),
            Err(e) => Err(store_error(e)),
        }
    }
    fn list(&mut self) -> Result<Vec<u16>, StoreError> { self.0.data_list().map_err(store_error) }
    fn room(&mut self) -> usize { self.0.data_room().unwrap_or(0) }
}

/// Waits for a touch (or PROG) while sending keepalives on `cid` and watching for its CANCEL.
struct DeviceUser<'a> {
    app: &'a App,
    cid: u32,
    start: Instant,
}

impl ctap2::User for DeviceUser<'_> {
    fn now_ms(&self) -> u64 { self.start.elapsed().as_millis() as u64 }

    fn presence(&mut self) -> ctap2::Up {
        log::info!("touch PB1 (or press PROG) to confirm");
        let start = Instant::now();
        loop {
            if start.elapsed() > PRESENCE_TIMEOUT {
                return ctap2::Up::Timeout;
            }
            // fails while USB is down (PROG held): nothing to tell the host then
            send(self.app, &hid::keepalive(self.cid, hid::STATUS_UPNEEDED)).ok();
            match self.app.wait_for_press(KEEPALIVE_MS) {
                Ok(()) => return ctap2::Up::Yes,
                Err(HidError::Timeout) => {}
                // refused on the device (the refuse pad, PC1): CTAP's "the user declined"
                Err(HidError::Refused) => return ctap2::Up::Denied,
                Err(e) => {
                    log::warn!("can't ask for a press: {:?}", e);
                    return ctap2::Up::Denied;
                }
            }
            while let Ok(r) = recv(self.app, 0) {
                if hid::is_cancel(&r, self.cid) {
                    return ctap2::Up::Cancelled;
                }
                send_all(self.app, &hid::busy_reply(&r, self.cid));
            }
        }
    }
}

/// The security key's interface: the app's first USB declaration (Cargo.toml).
const KEY: usize = 0;

/// The next CTAPHID report from the computer.
fn recv(app: &App, timeout_ms: u32) -> Result<hid::Report, HidError> {
    let r = app.usb_recv(KEY, timeout_ms)?;
    let mut report = [0u8; 64];
    let n = r.data().len().min(64);
    report[..n].copy_from_slice(&r.data()[..n]);
    Ok(report)
}

fn send(app: &App, r: &hid::Report) -> Result<(), HidError> { app.usb_send(KEY, r) }

fn send_all(app: &App, reports: &[hid::Report]) {
    for r in reports {
        if let Err(e) = send(app, r) {
            // usually USB went away (a PROG press): the host asks again
            log::info!("reply not sent: {:?}", e);
            break;
        }
    }
}

fn main() -> ! {
    let app = tiffin_app::init();
    let start = Instant::now();
    let mut h = hid::Hid::new();
    let mut auth = ctap2::Authenticator::new();
    loop {
        let timeout = if h.receiving() { MSG_TIMEOUT_MS } else { u32::MAX };
        let r = match recv(&app, timeout) {
            Ok(r) => r,
            Err(HidError::Timeout) => {
                send_all(&app, &h.timeout());
                continue;
            }
            Err(e) => {
                // The device selects the installed security key when it starts.
                log::error!("FIDO interface refused ({:?}); retrying in 5 s", e);
                std::thread::sleep(Duration::from_secs(5));
                continue;
            }
        };
        match h.push(&r) {
            hid::Event::None => {}
            hid::Event::Reply(reports) => send_all(&app, &reports),
            hid::Event::Cbor { cid, data } => {
                let mut user = DeviceUser { app: &app, cid, start };
                let resp = auth.handle(&data, &mut DeviceKeys(&app), &mut user, &mut DeviceStore(&app));
                send_all(&app, &hid::packets(cid, hid::CMD_CBOR, &resp));
            }
        }
    }
}
