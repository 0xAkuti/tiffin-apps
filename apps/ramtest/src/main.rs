//! tiffin-ramtest: takes and gives back RAM on request, to check the device's RAM limits
//! (Tiffin `docs/ram.md`). A test app, not for everyday use.
//!
//! | Op | Request | Answer |
//! | --- | --- | --- |
//! | 1 take | KiB (u32le) | ok, KiB held now (u32le) |
//! | 2 give back | - | ok (the heap returns the space to the kernel) |
//! | 3 trim | - | ok, 1 if any RAM went back now (else 0) |
//!
//! Taking more than the manifest's `ram` ends the app (out of RAM) and leaves the rest of the
//! device running.

use std::sync::Mutex;

const OK: u8 = 0;
const BAD_REQUEST: u8 = 1;

/// The blocks taken so far.
static HELD: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

fn held_kib(held: &[Vec<u8>]) -> u32 { (held.iter().map(Vec::len).sum::<usize>() / 1024) as u32 }

fn handle(request: &[u8]) -> Vec<u8> {
    let mut held = HELD.lock().unwrap();
    match request {
        [1, k @ ..] if k.len() == 4 => {
            let kib = u32::from_le_bytes(k.try_into().unwrap()) as usize;
            // 4 KiB at a time, each page written, so the pages are really taken
            for _ in 0..kib.div_ceil(4) {
                held.push(vec![0x5a; 4096]);
            }
            log::info!("ramtest: holding {} KiB", held_kib(&held));
            [&[OK][..], &held_kib(&held).to_le_bytes()].concat()
        }
        [2] => {
            held.clear();
            held.shrink_to_fit();
            log::info!("ramtest: gave everything back");
            vec![OK]
        }
        [3] => vec![OK, tiffin_app::HEAP.trim(0) as u8],
        _ => vec![BAD_REQUEST],
    }
}

fn main() -> ! {
    let app = tiffin_app::init();
    app.serve(|_app, request| handle(request))
}
