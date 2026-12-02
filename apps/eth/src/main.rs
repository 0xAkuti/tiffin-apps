//! tiffin-eth: an Ethereum account that wallets use as a Ledger (Tiffin `docs/eth.md`).
//!
//! The app answers Ledger's Ethereum app protocol (`tiffin-ledger-eth`) on two transports:
//! - the Ledger-compatible HID interface (`ledger-hid`), present in firmware built with
//!   usb-bao1x `ledger-compat`: MetaMask, Rabby, Ambire and `cast --ledger` find it as a Ledger;
//! - USB router frames (`usb-frames`, app id `io.github.0xakuti.tiffin.eth`): one APDU per frame,
//!   the response and status word back, for tests and tools on any firmware.
//!
//! Keys: BIP 32 along the path the wallet asks for, from a 64-byte seed derived from the key
//! service's X25519 key for purpose `eth` (an agreement with a fixed point, then HKDF-SHA512).
//! So the account is this app's on this device, the same at every start, and the device's
//! recovery words bring it back; it is not the account the same words give in other wallets.
//! The seed stays in this process. Every signature, and showing an address "on the device",
//! waits for a touch; a double tap refuses (`6985`, "rejected on the device").

use std::sync::{Mutex, OnceLock};


use tiffin_app::{App, HidError};
use tiffin_ledger_eth::app::{Ask, Device, EthApp};
use tiffin_ledger_eth::hid;
use zeroize::Zeroizing;

const PURPOSE: &str = "eth";
/// SHA-256 of "tiffin.eth.seed-point.v1", top bit cleared: only the holder of the key service's
/// `eth` key can compute the agreement with it.
const SEED_POINT: [u8; 32] = [
    0xae, 0xc5, 0xf6, 0xa5, 0x2f, 0x26, 0x04, 0xb3, 0x2c, 0x64, 0x65, 0x9a, 0x5e, 0xd9, 0xc4, 0x5a, 0x83, 0xca,
    0xa2, 0x0c, 0x69, 0x42, 0xaa, 0xd3, 0x61, 0xb2, 0x42, 0x61, 0xe1, 0x31, 0x58, 0x02,
];
const SEED_INFO: &[u8] = b"tiffin.eth.bip32-seed.v1";
/// How long a signature waits for a touch.
const TOUCH_MS: u32 = 30_000;

/// The Ledger interface thread's stack.
const LEDGER_STACK: usize = 32 * 1024;

/// One touch wait at a time across both transports.
static TOUCH: Mutex<()> = Mutex::new(());

struct DeviceSide<'a>(&'a App);

impl Device for DeviceSide<'_> {
    fn seed(&mut self) -> Option<Zeroizing<[u8; 64]>> {
        static SEED: OnceLock<Zeroizing<[u8; 64]>> = OnceLock::new();
        if let Some(s) = SEED.get() {
            return Some(s.clone());
        }
        let shared = self
            .0
            .x25519_agree(PURPOSE, &SEED_POINT)
            .map_err(|e| log::warn!("no seed from the key service: {:?}", e))
            .ok()?;
        let mut seed = Zeroizing::new([0u8; 64]);
        hkdf::Hkdf::<sha2::Sha512>::new(None, &shared[..]).expand(SEED_INFO, &mut seed[..]).expect("64 bytes");
        Some(SEED.get_or_init(|| seed).clone())
    }

    fn approve(&mut self, ask: Ask) -> bool {
        let _one = TOUCH.lock().unwrap_or_else(|e| e.into_inner());
        log::info!("touch the Dabao to approve: {:?} (double tap to refuse)", ask);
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
                // firmware without the interface, or another app holds it: frames only
                log::info!("no Ledger-compatible interface here; serving frames only");
                return;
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
    app.serve(move |app, apdu| eth.handle(apdu, &mut DeviceSide(app)))
}
