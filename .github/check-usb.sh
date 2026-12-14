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
check_usb "Keyboard" target/tiffin/tiffin-typer-*.tfn
check_usb "Mouse" target/tiffin/tiffin-mouse-*.tfn
check_usb "Media keys" target/tiffin/tiffin-media-*.tfn
check_usb "Smart card" target/tiffin/tiffin-openpgp-*.tfn
check_usb "Smart card" target/tiffin/tiffin-piv-*.tfn
