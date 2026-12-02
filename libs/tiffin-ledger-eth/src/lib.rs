//! Ledger's Ethereum app protocol for the Tiffin `eth` app (Tiffin `docs/eth.md`).
//! Security-critical.
//!
//! - [`hid`]: Ledger's HID framing (64-byte reports: channel, tag 5, sequence, APDU length).
//! - [`app`]: the Ethereum app's APDUs: addresses, transactions, personal messages, EIP-712
//!   (hashed), the configuration; the "provide" commands wallets send for clear signing are
//!   accepted and ignored (the Dabao has no screen).
//! - [`bip32`]: secp256k1 keys along a BIP 32 path, below the branch the device gives.
//! - [`rlp`]: just enough RLP to know where a transaction ends and which chain it is for.
//!
//! Pure logic: the app gives the branch `m/44'/60'` and asks the owner for a touch (`app::Device`).

pub mod app;
pub mod bip32;
pub mod hid;
pub mod rlp;

/// Keccak-256.
pub fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    use sha3::{Digest, Keccak256};
    let mut h = Keccak256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}
