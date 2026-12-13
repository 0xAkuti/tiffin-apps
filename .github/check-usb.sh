#!/bin/sh
# Older cargo-tiffin versions ignore USB tables. Check the signed packages before release.
set -eu
check_usb_role() {
    role=$1
    shift
    info=$(cargo tiffin info "$@")
    printf '%s\n' "$info" | grep -E "^[[:space:]]*permissions .*\\b${role}\\b"
}
check_usb_role fido target/tiffin/tiffin-fido-*.tfn
check_usb_role ledger-hid target/tiffin/tiffin-eth-*.tfn
