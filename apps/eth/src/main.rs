//! tiffin-eth: the recovery phrase's Ethereum accounts, which wallets use as a Ledger (Tiffin `docs/eth.md`).
//!
//! The app answers Ledger's Ethereum app protocol (`tiffin-ledger-eth`) on two transports:
//! - the Ledger channel (the app's USB declaration `ledger = true`): with it installed the
//!   Dabao starts with Ledger's USB IDs and the router interface also carries Ledger's framing.
//!   MetaMask, Rabby, Ambire and `cast --ledger` find it as a Ledger;
//! - USB router frames (`usb-frames`, app id `io.github.0xakuti.tiffin.eth`): one APDU per frame,
//!   the response and status word back, for tests and tools on any firmware; and Tiffin's own
//!   requests (`tiffin_request`: the accounts list for `tiffin eth accounts` and the web app).
//!
//! Keys: BIP 32 keys of the device's BIP39 seed inside the branch `m/44'/60'` this app's manifest
//! names (`wallets`), along the path the wallet asks for. So the accounts are the ones every
//! wallet makes from the device's recovery phrase (no passphrase). The key service keeps them and
//! signs; this app asks for the owner's touch first. Every signature, and showing an address "on
//! the device", waits for a touch; a touch of PC1 refuses (`6985`, "rejected on the device").

use std::sync::Mutex;


use tiffin_app::{App, Curve, HidError};
use tiffin_ledger_eth::app::{Ask, Device, EthApp};
use tiffin_ledger_eth::hid;

/// How long a signature waits for a touch.
const TOUCH_MS: u32 = 30_000;

/// The Ledger interface thread's stack.
const LEDGER_STACK: usize = 32 * 1024;

/// One touch wait at a time across both transports.
static TOUCH: Mutex<()> = Mutex::new(());

struct DeviceSide<'a>(&'a App);

impl Device for DeviceSide<'_> {
    fn public(&mut self, path: &[u32]) -> Option<([u8; 65], [u8; 32])> {
        let p = self.0.wallet_public(Curve::Secp256k1, path).map_err(|e| log::warn!("no key from the key service: {:?}", e)).ok()?;
        Some((p.key, p.chain_code))
    }

    fn sign(&mut self, path: &[u32], hash: &[u8; 32]) -> Option<([u8; 64], u8)> {
        self.0.wallet_sign(Curve::Secp256k1, path, hash).map_err(|e| log::warn!("the key service didn't sign: {:?}", e)).ok()
    }

    fn approve(&mut self, ask: Ask) -> bool {
        let _one = TOUCH.lock().unwrap_or_else(|e| e.into_inner());
        log::info!("touch the Dabao to approve: {:?} (touch PC1 to refuse)", ask);
        match self.0.wait_for_press(TOUCH_MS) {
            Ok(()) => true,
            Err(HidError::Refused) => {
                log::info!("refused on the Dabao");
                false
            }
            Err(e) => {
                log::info!("no touch: {:?}", e);
                false
            }
        }
    }
}

/// The Ledger channel: the app's first USB declaration (Cargo.toml).
const LEDGER: usize = 0;

/// The Ledger channel: reports in, APDUs out, replies on the request's channel.
fn ledger_loop(app: &'static App) {
    let (mut eth, mut frames) = (EthApp::new(), hid::Reassembler::new());
    loop {
        let r = match app.usb_recv(LEDGER, u32::MAX) {
            Ok(r) => {
                let mut report = [0u8; 64];
                let n = r.data().len().min(64);
                report[..n].copy_from_slice(&r.data()[..n]);
                report
            }
            Err(HidError::Denied) => {
                // the Ledger channel is off (another stored app declares it too, or this app
                // runs from RAM), or this app is being stopped (the router hands back the waiting receive first): frames only. The
                // thread idles, silently, rather than ending: nothing is in flight (a log
                // record, a thread exit) while the app manager ends the process.
                loop {
                    xous::wait_event();
                }
            }
            Err(e) => {
                log::warn!("ledger interface: {:?}", e);
                std::thread::sleep(std::time::Duration::from_secs(1));
                continue;
            }
        };
        if let Some((channel, apdu)) = frames.push(&r) {
            for rep in hid::reports(channel, &eth.handle(&apdu, &mut DeviceSide(app))) {
                if let Err(e) = app.usb_send(LEDGER, &rep) {
                    log::info!("reply not sent: {:?}", e);
                    break;
                }
            }
        }
    }
}

fn main() -> ! {
    let app: &'static App = Box::leak(Box::new(tiffin_app::init()));
    // std's default stack on Xous (128 KiB) is most of the app's RAM: signing needs far less
    std::thread::Builder::new()
        .stack_size(LEDGER_STACK)
        .spawn(move || ledger_loop(app))
        .map_err(|e| log::warn!("no thread for the Ledger interface: {:?}", e))
        .ok();
    let mut eth = EthApp::new();
    // frames: Tiffin's own requests (the accounts list), else Ledger's APDUs
    app.serve(move |app, req| {
        tiffin_ledger_eth::app::tiffin_request(req, &mut DeviceSide(app)).unwrap_or_else(|| eth.handle(req, &mut DeviceSide(app)))
    })
}
