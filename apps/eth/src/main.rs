//! tiffin-eth: the recovery phrase's Ethereum accounts, which wallets use as a Ledger (Tiffin `docs/eth.md`).
//!
//! The app answers Ledger's Ethereum app protocol (`tiffin-ledger-eth`) on two transports:
//! - the Ledger-compatible HID interface (`ledger-hid`), present in firmware built with
//!   usb-bao1x `ledger-compat`: MetaMask, Rabby, Ambire and `cast --ledger` find it as a Ledger;
//! - USB router frames (`usb-frames`, app id `io.github.0xakuti.tiffin.eth`): one APDU per frame,
//!   the response and status word back, for tests and tools on any firmware; and Tiffin's own
//!   requests (`tiffin_request`: the accounts list for `tiffin eth accounts` and the web app).
//!
//! Keys: the branch `m/44'/60'` of the device's BIP39 seed, which the key service gives this app
//! (`wallet-eth`); BIP 32 below it along the path the wallet asks for. So the accounts are the
//! ones every wallet makes from the device's recovery phrase (no passphrase).
//! The branch stays in this process. Every signature, and showing an address "on the device",
//! waits for a touch; a touch of PC1 refuses (`6985`, "rejected on the device").

use std::sync::{Mutex, OnceLock};


use tiffin_app::{App, HidError};
use tiffin_ledger_eth::app::{Ask, Device, EthApp};
use tiffin_ledger_eth::hid;
use zeroize::Zeroizing;

/// BIP44 coin type of Ethereum: the branch `m/44'/60'`.
const COIN: u32 = 60;
/// How long a signature waits for a touch.
const TOUCH_MS: u32 = 30_000;

/// The Ledger interface thread's stack.
const LEDGER_STACK: usize = 32 * 1024;

/// One touch wait at a time across both transports.
static TOUCH: Mutex<()> = Mutex::new(());

struct DeviceSide<'a>(&'a App);

impl Device for DeviceSide<'_> {
    fn branch(&mut self) -> Option<Zeroizing<[u8; 64]>> {
        static BRANCH: OnceLock<Zeroizing<[u8; 64]>> = OnceLock::new();
        if let Some(b) = BRANCH.get() {
            return Some(b.clone());
        }
        let b = self
            .0
            .wallet_node(COIN)
            .map_err(|e| log::warn!("no Ethereum branch from the key service: {:?}", e))
            .ok()?;
        Some(BRANCH.get_or_init(|| b).clone())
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

/// The Ledger-compatible HID interface: reports in, APDUs out, replies on the request's channel.
fn ledger_loop(app: &'static App) {
    let (mut eth, mut frames) = (EthApp::new(), hid::Reassembler::new());
    loop {
        let r = match app.ledger_recv(u32::MAX) {
            Ok(r) => r,
            Err(HidError::Denied) => {
                // firmware without the interface, another app holds it, or this app is being
                // stopped (the router hands back the waiting receive first): frames only. The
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
                if let Err(e) = app.ledger_send(&rep) {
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
