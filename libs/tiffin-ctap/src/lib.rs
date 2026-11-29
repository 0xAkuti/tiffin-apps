//! A FIDO2 security key for Tiffin (`apps/fido`, Tiffin `docs/fido.md`): CTAPHID framing,
//! CTAP 2.1 commands (passkeys, PIN, credential management) and the CBOR they need. No
//! syscalls: the app supplies the key service, the user's touch and its records on the device
//! through `ctap2::Keys`, `ctap2::User` and `store::Store`, so all of this runs in host tests.

pub mod cbor;
pub mod ctap2;
pub mod hid;
pub mod pin;
pub mod store;
