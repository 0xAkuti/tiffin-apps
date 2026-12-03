//! tiffin-dice: dice the computer can check (Tiffin `docs/games.md`).
//!
//! Rolls come from the device's true random number generator. Each signed roll carries the
//! app's P-256 signature over the dice, a roll number and a nonce the computer chose, so a
//! program on the computer can neither make up a roll nor play an old one back.
//! `tiffin_fair::dice` has the requests.

use tiffin_app::App;
use tiffin_fair::dice::{Dice, ST_KEYS};

/// The key's purpose; one key per app (input all zeros).
const PURPOSE: &str = "dice";

struct Dabao<'a>(&'a App);

impl tiffin_fair::Device for Dabao<'_> {
    fn random(&mut self) -> Result<[u8; 32], u8> { self.0.random().map_err(|e| log::warn!("random: {e:?}")).map_err(|_| ST_KEYS) }
    fn public(&mut self) -> Result<[u8; 64], u8> {
        self.0.p256_public(PURPOSE, &[0; 32]).map_err(|e| log::warn!("key: {e:?}")).map_err(|_| ST_KEYS)
    }
    fn sign(&mut self, digest: &[u8; 32]) -> Result<[u8; 64], u8> {
        self.0.p256_sign(PURPOSE, &[0; 32], digest).map_err(|e| log::warn!("sign: {e:?}")).map_err(|_| ST_KEYS)
    }
    fn load(&mut self) -> Result<Option<Vec<u8>>, u8> { Ok(None) }
    fn save(&mut self, _: &[u8]) -> Result<(), u8> { Ok(()) }
}

fn main() -> ! {
    let app = tiffin_app::init();
    let mut dice = Dice::new();
    app.serve(move |app, request| dice.handle(request, &mut Dabao(app)))
}
