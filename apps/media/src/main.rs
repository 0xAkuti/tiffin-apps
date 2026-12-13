//! tiffin-media: media keys (https://tiffin.akuti.xyz/docs/apps/media-keys/). Each request presses one key and
//! releases it: play or pause, next, previous, volume up and down, mute, stop. Only these keys,
//! so a computer program can't use the app to press others (such as launch keys).

use std::time::Duration;

use tiffin_app::{App, HidError};
use tiffin_hid_input::media;

/// The media keys: the app's only USB declaration.
const MEDIA: usize = 0;

const ST_BAD: u8 = 1;
const ST_NOT_CONNECTED: u8 = 5;

/// Sends `report`, waiting while the computer hasn't taken the last one.
fn send(app: &App, report: &[u8]) -> Result<(), HidError> {
    for _ in 0..400 {
        match app.usb_send(MEDIA, report) {
            Err(HidError::Busy) => std::thread::sleep(Duration::from_millis(5)),
            r => return r,
        }
    }
    Err(HidError::Busy)
}

fn handle(app: &App, request: &[u8]) -> Vec<u8> {
    let [key] = *request else { return vec![ST_BAD] };
    let Some(usage) = media::usage(key) else { return vec![ST_BAD] };
    match send(app, &media::press(usage)).and_then(|()| send(app, &media::RELEASE)) {
        Ok(()) => vec![0],
        Err(e) => {
            log::info!("media keys: {:?}", e);
            vec![ST_NOT_CONNECTED]
        }
    }
}

fn main() -> ! {
    let app = tiffin_app::init();
    app.serve(handle)
}
