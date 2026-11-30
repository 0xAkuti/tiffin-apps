//! tiffin-totp: RFC 6238 one-time codes (Tiffin `docs/totp.md`).
//!
//! Accounts live in this app's storage on the device, sealed under its identity; a host program
//! adds them and asks for codes with the current time (the Dabao has no battery-backed clock).
//! A code, and removing an account, need a touch of PB1 (or a press of PROG). `tiffin-otp`
//! `vault` has the protocol and the clock check.

use std::time::{Duration, Instant};

use tiffin_app::{App, DataError, HidError, KeyError};
use tiffin_otp::vault::{Device, StoreError, UnsealError, Vault};
use zeroize::Zeroizing;

/// The 1.0 app sealed accounts under this purpose; `import` opens those blobs.
const PURPOSE: &str = "totp";
/// How long a request waits for a touch (the host waits 30 s).
const PRESENCE_TIMEOUT: Duration = Duration::from_secs(20);

struct Dabao<'a> {
    app: &'a App,
    start: Instant,
}

fn store_error(e: DataError) -> StoreError {
    log::warn!("app data: {:?}", e);
    match e {
        DataError::Full => StoreError::Full,
        _ => StoreError::Failed,
    }
}

impl Device for Dabao<'_> {
    fn identity(&mut self) -> Option<[u8; 32]> {
        self.app.identity().ok().filter(|i| i.verified()).map(|i| i.identity)
    }
    fn read(&mut self, id: u16) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        self.app.data_read(id).map_err(store_error)
    }
    fn write(&mut self, id: u16, data: &[u8]) -> Result<(), StoreError> { self.app.data_write(id, data).map_err(store_error) }
    fn delete(&mut self, id: u16) -> Result<(), StoreError> {
        match self.app.data_delete(id) {
            Ok(()) | Err(DataError::NotFound) => Ok(()),
            Err(e) => Err(store_error(e)),
        }
    }
    fn list(&mut self) -> Result<Vec<u16>, StoreError> { self.app.data_list().map_err(store_error) }
    fn unseal(&mut self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, UnsealError> {
        self.app.unseal(PURPOSE, blob).map_err(|e| match e {
            KeyError::BadInput => UnsealError::BadBlob,
            _ => UnsealError::NoKey,
        })
    }
    fn presence(&mut self) -> bool {
        log::info!("touch PB1 (or press PROG) for the codes");
        match self.app.wait_for_press(PRESENCE_TIMEOUT.as_millis() as u32) {
            Ok(()) => true,
            Err(HidError::Timeout) => false,
            Err(e) => {
                log::warn!("can't ask for a touch: {:?}", e);
                false
            }
        }
    }
    fn now_ms(&self) -> u64 { self.start.elapsed().as_millis() as u64 }
}

fn main() -> ! {
    let app = tiffin_app::init();
    let start = Instant::now();
    let mut vault = Vault::new();
    app.serve(move |app, p| vault.handle(p, &mut Dabao { app, start }))
}
