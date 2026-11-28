//! bao-hello: a Bao app.
//!
//! Programs on the computer reach it through the device's USB router, by app id `org.bao.hello`.
//! A request is an op byte and data; an answer is a status byte (0 ok, 1 bad request,
//! 2 refused) and data.
//!
//! | Op | Request | Answer |
//! | --- | --- | --- |
//! | 1 hello | a name | `hello, <name>` |
//! | 2 identity | - | this app's identity (32 bytes) |
//! | 3 seal | a secret (up to 256 bytes) | a blob only this app on this device can open |
//! | 4 unseal | a blob from op 3 | the secret |
//!
//! Try it: `python3 apps/hello/host/bao-hello.py hello world` (or `bao send org.bao.hello 01776f726c64`).

use bao_app::App;

const OK: u8 = 0;
const BAD_REQUEST: u8 = 1;
const REFUSED: u8 = 2;
/// Separates this use of the app's keys from others (1-32 of a-z 0-9 . _ -).
const PURPOSE: &str = "notes";

fn handle(app: &App, request: &[u8]) -> Vec<u8> {
    let Some((&op, data)) = request.split_first() else { return vec![BAD_REQUEST] };
    let answer = |r: Result<Vec<u8>, bao_app::KeyError>| match r {
        Ok(v) => [&[OK][..], &v].concat(),
        Err(e) => {
            log::warn!("key service: {e:?}");
            vec![REFUSED]
        }
    };
    match op {
        1 => [&[OK][..], b"hello, ", data].concat(),
        2 => match app.identity() {
            Ok(id) => [&[OK][..], &id.identity[..]].concat(),
            Err(_) => vec![REFUSED],
        },
        3 => answer(app.seal(PURPOSE, data)),
        4 => answer(app.unseal(PURPOSE, data).map(|s| s.to_vec())),
        _ => vec![BAD_REQUEST],
    }
}

fn main() -> ! {
    let app = bao_app::init();
    app.serve(handle)
}
