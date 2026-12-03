//! tiffin-blackjack: blackjack against the Dabao (Tiffin `docs/games.md`).
//!
//! The device shuffles with its true random number generator, signs a commitment to the deck
//! before the first card, and shows the deck after the hand: the computer checks that every
//! card was the next one of that deck. The chips are a record in this app's storage, sealed to
//! it, so no program on the computer can change them. `tiffin_fair::blackjack` has the requests.

use tiffin_app::{App, DataError};
use tiffin_fair::blackjack::{Blackjack, ST_KEYS, ST_STORAGE};

/// The key's purpose; one key per app (input all zeros).
const PURPOSE: &str = "deck";
/// The chips' record.
const CHIPS: u16 = 1;

struct Dabao<'a>(&'a App);

fn storage(e: DataError) -> u8 {
    log::warn!("app data: {e:?}");
    ST_STORAGE
}

impl tiffin_fair::Device for Dabao<'_> {
    fn random(&mut self) -> Result<[u8; 32], u8> { self.0.random().map_err(|e| log::warn!("random: {e:?}")).map_err(|_| ST_KEYS) }
    fn public(&mut self) -> Result<[u8; 64], u8> {
        self.0.p256_public(PURPOSE, &[0; 32]).map_err(|e| log::warn!("key: {e:?}")).map_err(|_| ST_KEYS)
    }
    fn sign(&mut self, digest: &[u8; 32]) -> Result<[u8; 64], u8> {
        self.0.p256_sign(PURPOSE, &[0; 32], digest).map_err(|e| log::warn!("sign: {e:?}")).map_err(|_| ST_KEYS)
    }
    fn load(&mut self) -> Result<Option<Vec<u8>>, u8> { self.0.data_read(CHIPS).map(|r| r.map(|r| r.to_vec())).map_err(storage) }
    fn save(&mut self, data: &[u8]) -> Result<(), u8> { self.0.data_write(CHIPS, data).map_err(storage) }
}

fn main() -> ! {
    let app = tiffin_app::init();
    let mut game = Blackjack::new();
    app.serve(move |app, request| game.handle(request, &mut Dabao(app)))
}
