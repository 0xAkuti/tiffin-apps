//! How much stack making the key and signing take on this machine (fips204 keeps everything on
//! the stack: about 128 KiB on x86-64; on the board signing needs more than 160 KiB).

use tiffin_ssh_pq::{Key, SIG_LEN};

fn runs_in(stack: usize, sign: bool) -> bool {
    std::thread::Builder::new()
        .stack_size(stack)
        .spawn(move || {
            let k = Key::from_seeds(&[1; 32], &[2; 32]);
            if sign {
                let mut sig = [0u8; SIG_LEN];
                k.sign(b"data", &[3; 32], &mut sig);
            }
        })
        .unwrap()
        .join()
        .is_ok()
}

/// One size per run (an overflow aborts the process): STACK_KIB=64 SIGN=1 cargo test --release
/// -p tiffin-ssh-pq --test stack -- --ignored
#[test]
#[ignore]
fn fits() {
    let kib: usize = std::env::var("STACK_KIB").unwrap().parse().unwrap();
    assert!(runs_in(kib * 1024, std::env::var("SIGN").is_ok()));
}
