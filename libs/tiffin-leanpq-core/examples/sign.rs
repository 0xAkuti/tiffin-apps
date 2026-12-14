//! Test vectors: `sign SEED_HEX MESSAGE_HEX...` prints the public key, then a signature per message (hex). A
//! 32-byte message is signed as an account checks a hash: followed by eight zero bytes.

use tiffin_leanpq_core::{MESSAGE_LEN, SIG_LEN, Scratch, SecretKey, Soft, verify};

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim_start_matches("0x");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let seed: [u8; 32] = unhex(&args[0]).try_into().expect("a 32-byte seed");
    let (mut k, mut scratch) = (Soft::new(128), Scratch::new());
    let key = SecretKey::generate(&seed, &mut k, &mut scratch, &mut |_| true).unwrap();
    println!("{}", hex(&key.public()));
    for m in &args[1..] {
        let mut msg = unhex(m);
        msg.resize(MESSAGE_LEN, 0);
        let msg: [u8; MESSAGE_LEN] = msg.try_into().unwrap();
        let mut sig = Box::new([0u8; SIG_LEN]);
        key.sign(&msg, &mut sig, &mut k, &mut scratch, &mut |_| true).unwrap();
        assert!(verify(&key.public(), &msg, &sig));
        println!("{}", hex(&sig[..]));
    }
}
