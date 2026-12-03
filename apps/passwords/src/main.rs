//! tiffin-passwords: logins kept on the Dabao (Tiffin `docs/passwords.md`).
//!
//! Logins live in this app's storage on the device, sealed under its identity. Listing shows
//! names and usernames; a password comes out only after a touch of PB1 (a 2 s hold unlocks the
//! app for 5 minutes), and removing a login needs a touch of its own. New passwords are made
//! from the device's true random number generator. `tiffin-passwords-core` has the requests.

use tiffin_app::{App, DataError, HidError, KeyError};
use tiffin_passwords_core::{Device, StoreError, ST_BUSY, ST_NO_TOUCH, ST_REFUSED, ST_STORAGE};
use zeroize::Zeroizing;

/// How long a request waits for a touch (the host waits 30 s).
const TOUCH_MS: u32 = 20_000;

struct Dabao<'a>(&'a App);

fn store_error(e: DataError) -> StoreError {
    log::warn!("app data: {:?}", e);
    match e {
        DataError::Full => StoreError::Full,
        _ => StoreError::Failed,
    }
}

impl Device for Dabao<'_> {
    fn read(&mut self, id: u16) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> { self.0.data_read(id).map_err(store_error) }
    fn write(&mut self, id: u16, data: &[u8]) -> Result<(), StoreError> { self.0.data_write(id, data).map_err(store_error) }
    fn delete(&mut self, id: u16) -> Result<(), StoreError> {
        match self.0.data_delete(id) {
            Ok(()) | Err(DataError::NotFound) => Ok(()),
            Err(e) => Err(store_error(e)),
        }
    }
    fn list(&mut self) -> Result<Vec<u16>, StoreError> { self.0.data_list().map_err(store_error) }

    fn approve(&mut self, window: bool) -> Result<(), u8> {
        log::info!("touch PB1 to approve; PC1 refuses");
        let r = if window { self.0.wait_for_touch_or_window(TOUCH_MS).map(|_| ()) } else { self.0.wait_for_press(TOUCH_MS) };
        r.map_err(|e| match e {
            HidError::Refused => ST_REFUSED,
            HidError::Busy => ST_BUSY,
            e => {
                log::info!("no touch: {:?}", e);
                ST_NO_TOUCH
            }
        })
    }

    fn random(&mut self) -> Result<[u8; 32], u8> {
        self.0.random().map_err(|e: KeyError| {
            log::warn!("no random numbers: {:?}", e);
            ST_STORAGE
        })
    }
}

fn main() -> ! {
    let app = tiffin_app::init();
    app.serve(|app, request| tiffin_passwords_core::handle(request, &mut Dabao(app)))
}
