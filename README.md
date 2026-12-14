# Tiffin apps

The apps of the Tiffin project, built with the [Tiffin SDK](https://github.com/0xAkuti/tiffin-sdk). This
repository is also the example of how an app repository is laid out.

| App | Id | What it does | On the computer |
| --- | --- | --- | --- |
| [age](apps/age) | `io.github.0xakuti.tiffin.age` | decrypts [age](https://age-encryption.org) files with a key that never leaves the device | `age -d -i tiffin.txt` with `age-plugin-tiffin` |
| [totp](apps/totp) | `io.github.0xakuti.tiffin.totp` | one-time login codes; accounts stay on the device, each code needs a touch | `tiffin totp ...` (declared commands) |
| [fido](apps/fido) | `io.github.0xakuti.tiffin.fido` | a FIDO2 security key with passkeys, confirmed with a touch | a web browser |
| [ssh](apps/ssh) | `io.github.0xakuti.tiffin.ssh` | an Ed25519 and a post-quantum (`ssh-mldsa44-ed25519`) SSH key that never leave the device; each signature needs a touch | `tiffin ssh-agent` |
| [eth](apps/eth) | `io.github.0xakuti.tiffin.eth` | the recovery phrase's Ethereum accounts; wallets use the Dabao as a Ledger | MetaMask, Rabby, Foundry; `tiffin eth accounts` |
| [ethpq](apps/ethpq) | `io.github.0xakuti.tiffin.ethpq` | a post-quantum key for an Ethereum smart account (leanSPHINCS, EIP-8141); each signature needs a touch | `tiffin ethpq` |
| [leanpq](apps/leanpq) | `io.github.0xakuti.tiffin.leanpq` | PQ Account: a post-quantum key for an Ethereum smart account, leanSPHINCS as [ethereum/lean-sphincs](https://github.com/ethereum/lean-sphincs) specifies it; each signature needs a touch | `tiffin leanpq`, the web app |
| [nostr](apps/nostr) | `io.github.0xakuti.tiffin.nostr` | the recovery phrase's Nostr key (NIP-06): signs events and does NIP-44 with a touch | the web app's remote signer, `tiffin nostr` |
| [passwords](apps/passwords) | `io.github.0xakuti.tiffin.passwords` | logins kept on the device; passwords made by its TRNG, each shown after a touch | the web app, `tiffin pass ...` (declared commands) |
| [dice](apps/dice) | `io.github.0xakuti.tiffin.dice` | dice from the TRNG, each roll signed so nobody can fake one | the web app, `tiffin dice roll` |
| [blackjack](apps/blackjack) | `io.github.0xakuti.tiffin.blackjack` | blackjack from a deck the device signs before dealing and shows after; chips kept on the device | the web app |
| [openpgp](apps/openpgp) | `io.github.0xakuti.tiffin.openpgp` | an OpenPGP card: Ed25519 and Curve25519 keys made on the device, each use after a touch | GnuPG, `ssh` through `gpg-agent` |
| [piv](apps/piv) | `io.github.0xakuti.tiffin.piv` | a PIV smart card: three P-256 keys with the card's own certificates | OpenSC, `ssh`, logins |
| [typer](apps/typer) | `io.github.0xakuti.tiffin.typer` | a keyboard that types text or a new random password after a touch (US layout) | `tiffin typer ...` (declared commands) |
| [mouse](apps/mouse) | `io.github.0xakuti.tiffin.mouse` | a mouse that draws shapes after a touch and keeps the computer awake | `tiffin mouse ...` (declared commands) |
| [media](apps/media) | `io.github.0xakuti.tiffin.media` | media keys: play, skip, volume | `tiffin media ...` (declared commands) |
| [hello](apps/hello) | `io.github.0xakuti.tiffin.hello` | the SDK's example: hello, its identity, sealing a note | `tiffin hello ...` (declared commands) |
| [ramtest](apps/ramtest) | `io.github.0xakuti.tiffin.ramtest` | a test app that takes and gives back RAM (not released: build it yourself) | `tiffin dev send` |
| [leanpq-bench](apps/leanpq-bench) | `io.github.0xakuti.tiffin.leanpq.bench` | times the PQ Account's signatures phase by phase, with a fixed test key (not released: build it yourself; `bench.py`) | `apps/leanpq-bench/bench.py` |

Install (with the [tiffin CLI](https://github.com/0xAkuti/tiffin): `pipx install git+https://github.com/0xAkuti/tiffin`):

```sh
tiffin search
tiffin install totp          # by name from index.json, checked against the developer it names
tiffin totp add github JBSWY3DPEHPK3PXP
tiffin totp code
```

All apps are signed with the Tiffin developer key `f8d612f1838b9601`
(`f8d612f1838b9601c897fec67c5026cb0125b335a95df0512493e626b079474c`).

## Layout

```
apps/<app>/          one package per app; [package.metadata.tiffin] in its Cargo.toml
libs/                crates shared with host tools (frame protocols, OTP, CTAP, Ledger's Ethereum, Nostr, passwords, games)
index.json           the app index: `tiffin index add https://raw.githubusercontent.com/0xAkuti/tiffin-apps/main/index.json`
.github/workflows/   ci.yml (build every app), release.yml (signed release on a v* tag)
```

## Build

Use cargo-tiffin from the SDK repository with support for [USB declarations](https://tiffin.akuti.xyz/docs/develop/permissions/).
Version 0.2.0 ignores the new tables. Check that the signed Security key and Ethereum packages show
`fido` and `ledger-hid` respectively before distributing them.

```sh
cargo tiffin setup                       # once
cargo tiffin build                       # target/tiffin/*.tfn, signed with your developer key
cargo test -p tiffin-otp -p tiffin-age-api -p tiffin-ctap -p tiffin-passwords-core -p tiffin-fair -p tiffin-leansphincs  # host tests
```

A build with your own key makes your own apps (other identities, other keys), not Tiffin's.
To check a release against this source: `cargo tiffin verify tiffin-totp-2.0.0.tfn -p tiffin-totp`.

Each app declares in its `Cargo.toml` the RAM it holds (`ram`) and how the computer uses it:
its commands (`[package.metadata.tiffin.cli]`, run as `tiffin APP ...`) or an adapter (`age-plugin`,
`browser`).

Release: push a `v*` tag; the workflow builds with the `TIFFIN_DEVELOPER_KEY` secret, checks
that `index.json` names the key that signed the packages, and publishes them.
