//! tiffin-fido: a FIDO2 security key (Tiffin `docs/fido.md`).
//!
//! Browsers reach it on the FIDO HID interface (WebAuthn, CTAP2 over CTAPHID). Each credential's
//! P-256 key is derived in the key service for this app and never leaves it (`tiffin-ctap`
//! explains the credential ids). Registering and signing in need a touch of the PB1 pin (or a
//! press of PROG; on a Dabao that disconnects USB until it is released, and the browser repeats
//! its request when the device is back: usb-bao1x `presence.rs` approves that one repeat).

use std::time::{Duration, Instant};

use tiffin_app::{App, HidError};
use tiffin_ctap::{ctap2, hid};

const PURPOSE: &str = "fido";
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
}

/// Waits for a touch (or PROG) while sending keepalives on `cid` and watching for its CANCEL.
struct DeviceUser<'a> {
    app: &'a App,
    cid: u32,
}

impl ctap2::User for DeviceUser<'_> {
    fn presence(&mut self) -> ctap2::Up {
        log::info!("touch PB1 (or press PROG) to confirm");
        let start = Instant::now();
        loop {
            if start.elapsed() > PRESENCE_TIMEOUT {
                return ctap2::Up::Timeout;
            }
            // fails while USB is down (PROG held): nothing to tell the host then
            self.app.fido_send(&hid::keepalive(self.cid, hid::STATUS_UPNEEDED)).ok();
            match self.app.wait_for_press(KEEPALIVE_MS) {
                Ok(()) => return ctap2::Up::Yes,
                Err(HidError::Timeout) => {}
                Err(e) => {
                    log::warn!("can't ask for a press: {:?}", e);
                    return ctap2::Up::Denied;
                }
            }
            while let Ok(r) = self.app.fido_recv(0) {
                if hid::is_cancel(&r, self.cid) {
                    return ctap2::Up::Cancelled;
                }
                send_all(self.app, &hid::busy_reply(&r, self.cid));
            }
        }
    }
}

fn send_all(app: &App, reports: &[hid::Report]) {
    for r in reports {
        if let Err(e) = app.fido_send(r) {
            // usually USB went away (a PROG press): the host asks again
            log::info!("reply not sent: {:?}", e);
            break;
        }
    }
}

fn main() -> ! {
    let app = tiffin_app::init();
    let mut h = hid::Hid::new();
    loop {
        let timeout = if h.receiving() { MSG_TIMEOUT_MS } else { u32::MAX };
        let r = match app.fido_recv(timeout) {
            Ok(r) => r,
            Err(HidError::Timeout) => {
                send_all(&app, &h.timeout());
                continue;
            }
            Err(e) => {
                // no `fido` permission, or another app holds the interface: try again later
                log::error!("FIDO interface refused ({:?}); retrying in 5 s", e);
                std::thread::sleep(Duration::from_secs(5));
                continue;
            }
        };
        match h.push(&r) {
            hid::Event::None => {}
            hid::Event::Reply(reports) => send_all(&app, &reports),
            hid::Event::Cbor { cid, data } => {
                let resp = ctap2::handle(&data, &mut DeviceKeys(&app), &mut DeviceUser { app: &app, cid });
                send_all(&app, &hid::packets(cid, hid::CMD_CBOR, &resp));
            }
        }
    }
}
