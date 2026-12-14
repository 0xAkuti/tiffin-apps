//! tiffin-typer: a keyboard that types after a touch (https://tiffin.akuti.xyz/docs/apps/typer/).
//!
//! `tiffin typer type TEXT` types the text where the cursor is; `tiffin typer password` types a
//! new random password from the device's random number generator, which nobody keeps (the
//! website or password manager on the computer saves what was typed). Either needs a touch of
//! PB1 first. The firmware also refuses key presses without a recent touch, so a computer
//! program can't make this app type on its own. Text is never logged.
//!
//! The app's page in the web app types for the computer's keyboard layout: it sends key presses
//! (Shift and AltGr only) it worked out for the layout, and the app presses them.

use std::time::Duration;

use tiffin_app::{App, HidError};
use tiffin_hid_input::{keyboard, password};
use zeroize::Zeroizing;

/// The keyboard: the app's only USB declaration.
const KEYBOARD: usize = 0;
const TOUCH_MS: u32 = 20_000;

const ST_BAD: u8 = 1;
const ST_NO_TOUCH: u8 = 2;
const ST_REFUSED: u8 = 3;
const ST_CANT_TYPE: u8 = 4;
const ST_NOT_CONNECTED: u8 = 5;
const ST_BUSY: u8 = 6;

fn status(e: HidError) -> u8 {
    match e {
        HidError::Timeout | HidError::NeedsTouch => ST_NO_TOUCH,
        HidError::Refused => ST_REFUSED,
        HidError::Busy => ST_BUSY,
        e => {
            log::info!("keyboard: {:?}", e);
            ST_NOT_CONNECTED
        }
    }
}

/// Sends `report`, waiting while the computer hasn't taken the last one.
fn send(app: &App, report: &[u8]) -> Result<(), HidError> {
    for _ in 0..400 {
        match app.usb_send(KEYBOARD, report) {
            Err(HidError::Busy) => std::thread::sleep(Duration::from_millis(5)),
            r => return r,
        }
    }
    Err(HidError::Busy)
}

/// Asks for a touch, then types `reports`. Releases every key if it stops early.
fn type_reports(app: &App, reports: &[keyboard::Report]) -> Vec<u8> {
    log::info!("touch PB1 to type; PC1 refuses");
    if let Err(e) = app.wait_for_press(TOUCH_MS) {
        return vec![status(e)];
    }
    for r in reports {
        if let Err(e) = send(app, r) {
            let _ = send(app, &keyboard::RELEASE);
            return vec![status(e)];
        }
    }
    vec![0]
}

fn handle(app: &App, request: &[u8]) -> Vec<u8> {
    match request {
        [1, text @ ..] if !text.is_empty() => {
            let Ok(text) = core::str::from_utf8(text) else { return vec![ST_BAD] };
            match keyboard::reports(text) {
                Ok(r) => type_reports(app, &Zeroizing::new(r)),
                Err(_) => vec![ST_CANT_TYPE],
            }
        }
        // keys worked out for the computer's layout (the app's page): pairs of modifiers and key code
        [3, keys @ ..] => match keyboard::keys(keys) {
            Some(r) => type_reports(app, &Zeroizing::new(r)),
            None => vec![ST_BAD],
        },
        [2, len] => {
            let mut pw = Zeroizing::new([0u8; password::MAX]);
            let mut failed = false;
            let n = password::make(*len as usize, || app.random().unwrap_or_else(|_| {
                failed = true;
                [0; 32]
            }), &mut pw[..]);
            if failed {
                log::warn!("no random numbers");
                return vec![ST_BAD];
            }
            let text = core::str::from_utf8(&pw[..n]).unwrap_or_default();
            match keyboard::reports(text) {
                Ok(r) => type_reports(app, &Zeroizing::new(r)),
                Err(_) => vec![ST_BAD],
            }
        }
        _ => vec![ST_BAD],
    }
}

fn main() -> ! {
    let app = tiffin_app::init();
    app.serve(handle)
}
