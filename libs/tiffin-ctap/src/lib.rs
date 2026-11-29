//! A FIDO2 security key for Tiffin (`apps/fido`, Tiffin `docs/fido.md`): CTAPHID framing,
//! CTAP2 commands and the CBOR they need. No syscalls: the app supplies the key service and
//! the user's press through `ctap2::Keys` and `ctap2::User`, so all of this runs in host tests.

pub mod cbor;
pub mod ctap2;
pub mod hid;
