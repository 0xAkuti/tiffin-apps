//! tiffin-usbtest: exercises the USB interfaces apps declare (Tiffin `docs/usb-router.md`). A
//! test app, not for everyday use. Each function is a feature, so the bench firmware (one
//! endpoint for apps) can take them one at a time (`tiffin-usbtest-vendor`, `-keyboard`, `-card`):
//!
//! - vendor HID (page 0xFF00, 64-byte reports): answers each output report with the same bytes;
//! - keyboard: answers each LED report with an empty report, after F24 for the touch gate test:
//!   Num Lock alone tries it without a touch, Caps Lock alone after one;
//! - smart card applet `F0 54 69 66 66 69 6E 54`: `SELECT` answers `9000`, INS `01` its data
//!   back and `9000`, anything else `6D00`.

use std::time::Duration;

use tiffin_app::App;

/// Declaration indexes, in the order of the package's USB tables (vendor, keyboard, card).
const VENDOR: Option<usize> = if cfg!(feature = "vendor") { Some(0) } else { None };
const KEYBOARD: Option<usize> = if cfg!(feature = "keyboard") { Some(cfg!(feature = "vendor") as usize) } else { None };
const CARD: bool = cfg!(feature = "card");

const STACK: usize = 16 * 1024;

fn vendor(app: &App, i: usize) -> ! {
    loop {
        match app.usb_recv(i, u32::MAX) {
            Ok(r) => {
                if let Err(e) = app.usb_send(i, r.data()) {
                    log::info!("vendor: echo not sent: {:?}", e);
                }
            }
            Err(e) => {
                log::warn!("vendor: {:?}", e);
                std::thread::sleep(Duration::from_secs(5));
            }
        }
    }
}

/// F24, which computers leave unbound: the key the touch gate test presses.
const F24: [u8; 8] = [0, 0, 0x73, 0, 0, 0, 0, 0];

fn keyboard(app: &App, i: usize) -> ! {
    loop {
        match app.usb_recv(i, u32::MAX) {
            // an LED report: Num Lock alone tries F24 at once, Caps Lock alone after a touch
            // (the firmware refuses a key without one). Otherwise, and if F24 isn't sent, the
            // answer is a report with no key pressed.
            Ok(r) => {
                let led = r.data().first().copied().unwrap_or(0);
                let touched = led != 0x02 || app.wait_for_press(20_000).map_err(|e| log::info!("keyboard: no touch: {:?}", e)).is_ok();
                let key = matches!(led, 0x01 | 0x02) && touched;
                let sent = key && match app.usb_send(i, &F24) {
                    Ok(()) => true,
                    Err(e) => {
                        log::info!("keyboard: F24 not sent: {:?}", e);
                        false
                    }
                };
                if sent {
                    std::thread::sleep(Duration::from_millis(20));
                }
                if let Err(e) = app.usb_send(i, &[0; 8]) {
                    log::info!("keyboard: report not sent: {:?}", e);
                }
            }
            Err(e) => {
                log::warn!("keyboard: {:?}", e);
                std::thread::sleep(Duration::from_secs(5));
            }
        }
    }
}

/// The response to a command APDU.
fn respond(apdu: &[u8]) -> Vec<u8> {
    if apdu.len() < 4 {
        return vec![0x67, 0x00];
    }
    match apdu[1] {
        // the reader only passes on a SELECT of this applet
        0xA4 => vec![0x90, 0x00],
        0x01 => {
            let data = match apdu.get(4) {
                Some(&lc) if apdu.len() >= 5 + lc as usize => &apdu[5..5 + lc as usize],
                _ => &[][..],
            };
            [data, &[0x90, 0x00]].concat()
        }
        _ => vec![0x6D, 0x00],
    }
}

fn card(app: &App) -> ! {
    loop {
        match app.apdu_recv(u32::MAX) {
            Ok(c) => {
                if let Err(e) = app.apdu_reply(&respond(c.data())) {
                    log::info!("card: reply not sent: {:?}", e);
                }
            }
            Err(e) => {
                log::warn!("card: {:?}", e);
                std::thread::sleep(Duration::from_secs(5));
            }
        }
    }
}

fn spawn(name: &str, f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new().stack_size(STACK).spawn(f).map_err(|e| log::warn!("no {} thread: {:?}", name, e)).ok();
}

fn main() -> ! {
    let app: &'static App = Box::leak(Box::new(tiffin_app::init()));
    if let Some(i) = KEYBOARD {
        spawn("keyboard", move || keyboard(app, i));
    }
    if CARD {
        spawn("card", move || card(app));
    }
    match VENDOR {
        Some(i) => vendor(app, i),
        None => loop {
            std::thread::park();
        },
    }
}
