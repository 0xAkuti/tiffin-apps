//! tiffin-mouse: a mouse that draws and keeps the computer awake (https://tiffin.akuti.xyz/docs/apps/mouse/).
//!
//! `tiffin mouse draw circle` draws with the left button held, for a paint app; `tiffin mouse
//! awake 60` moves the pointer one pixel and back every few seconds for an hour, so the
//! computer doesn't sleep. Each starts with a touch of PB1. The firmware refuses moves without
//! a touch in the last 10 seconds (or a move in the last 10 seconds), so keeping awake keeps
//! going on its own until it ends, `tiffin mouse stop`, or `tiffin lock`. `[4]` says how many
//! seconds are left, for the app's page.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use tiffin_app::{App, HidError};
use tiffin_hid_input::mouse::{self, Shape};

/// The mouse: the app's only USB declaration.
const MOUSE: usize = 0;
const TOUCH_MS: u32 = 20_000;
/// How often keeping awake moves the pointer: well within the firmware's 10 seconds.
const NUDGE: Duration = Duration::from_secs(4);
const STACK: usize = 16 * 1024;

const ST_BAD: u8 = 1;
const ST_NO_TOUCH: u8 = 2;
const ST_REFUSED: u8 = 3;
const ST_NOT_CONNECTED: u8 = 5;
const ST_BUSY: u8 = 6;

/// Until when to keep the computer awake, in seconds since the app started (0: not).
static AWAKE_UNTIL: AtomicU32 = AtomicU32::new(0);

fn status(e: HidError) -> u8 {
    match e {
        HidError::Timeout | HidError::NeedsTouch => ST_NO_TOUCH,
        HidError::Refused => ST_REFUSED,
        HidError::Busy => ST_BUSY,
        e => {
            log::info!("mouse: {:?}", e);
            ST_NOT_CONNECTED
        }
    }
}

/// Sends `report`, waiting while the computer hasn't taken the last one.
fn send(app: &App, report: &[u8]) -> Result<(), HidError> {
    for _ in 0..400 {
        match app.usb_send(MOUSE, report) {
            Err(HidError::Busy) => std::thread::sleep(Duration::from_millis(5)),
            r => return r,
        }
    }
    Err(HidError::Busy)
}

fn touch(app: &App) -> Result<(), u8> {
    log::info!("touch PB1 to move the pointer; PC1 refuses");
    app.wait_for_press(TOUCH_MS).map_err(status)
}

fn draw(app: &App, shape: Shape, size: u16) -> Result<(), u8> {
    touch(app)?;
    for r in mouse::draw(shape, size) {
        if let Err(e) = send(app, &r) {
            let _ = send(app, &mouse::RELEASE);
            return Err(status(e));
        }
    }
    Ok(())
}

/// Keeps the computer awake while `AWAKE_UNTIL` is ahead: one pixel right and back.
fn awake(app: &App, start: Instant) -> ! {
    loop {
        std::thread::sleep(NUDGE);
        if start.elapsed().as_secs() as u32 >= AWAKE_UNTIL.load(Ordering::Relaxed) {
            continue;
        }
        for dx in [1, -1] {
            match send(app, &mouse::nudge(dx)) {
                Ok(()) | Err(HidError::Busy) | Err(HidError::Hangup) => {}
                Err(e) => {
                    log::info!("keeping awake stopped: {:?}", e);
                    AWAKE_UNTIL.store(0, Ordering::Relaxed);
                    break;
                }
            }
        }
    }
}

fn handle(app: &App, request: &[u8], start: Instant) -> Vec<u8> {
    // how long it keeps the computer awake still, in seconds (the app's page counts down)
    if request == [4] {
        let left = AWAKE_UNTIL.load(Ordering::Relaxed).saturating_sub(start.elapsed().as_secs() as u32);
        return [&[0][..], &left.to_le_bytes()].concat();
    }
    let r = match *request {
        [1, shape, a, b] => match Shape::from_u8(shape) {
            Some(s) => draw(app, s, u16::from_le_bytes([a, b])),
            None => Err(ST_BAD),
        },
        [2, a, b] => {
            let minutes = u16::from_le_bytes([a, b]).clamp(1, 720) as u32;
            touch(app).and_then(|()| {
                // the first move now, while the touch counts
                send(app, &mouse::nudge(1)).and_then(|()| send(app, &mouse::nudge(-1))).map_err(status)?;
                AWAKE_UNTIL.store(start.elapsed().as_secs() as u32 + minutes * 60, Ordering::Relaxed);
                Ok(())
            })
        }
        [3] => {
            AWAKE_UNTIL.store(0, Ordering::Relaxed);
            Ok(())
        }
        _ => Err(ST_BAD),
    };
    vec![r.err().unwrap_or(0)]
}

fn main() -> ! {
    let app: &'static App = Box::leak(Box::new(tiffin_app::init()));
    let start = Instant::now();
    std::thread::Builder::new()
        .stack_size(STACK)
        .spawn(move || awake(app, start))
        .map_err(|e| log::warn!("no keep-awake thread: {:?}", e))
        .ok();
    app.serve(move |app, request| handle(app, request, start))
}
