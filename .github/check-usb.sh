#!/bin/sh
# Older cargo-tiffin versions ignore USB tables. Check the signed packages declare their
# interfaces before release.
set -eu
check_usb() {
    label=$1
    shift
    info=$(cargo tiffin info "$@")
    printf '%s\n' "$info" | grep -E "^[[:space:]]*usb 0 +${label}:"
}
check_usb "Security key" target/tiffin/tiffin-fido-*.tfn
check_usb "Ledger" target/tiffin/tiffin-eth-*.tfn
