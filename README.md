# Tiffin apps

The apps of the Tiffin project, built with the [Tiffin SDK](https://github.com/0xAkuti/tiffin-sdk). This
repository is also the example of how an app repository is laid out.

| App | Id | What it does | On the computer |
| --- | --- | --- | --- |
| [age](apps/age) | `io.github.0xakuti.tiffin.age` | decrypts [age](https://age-encryption.org) files with a key that never leaves the device | `age -d -i tiffin.txt` with `age-plugin-tiffin` |
| [totp](apps/totp) | `io.github.0xakuti.tiffin.totp` | one-time login codes; accounts stay on the device, each code needs a touch | `tiffin-totp` |
| [fido](apps/fido) | `io.github.0xakuti.tiffin.fido` | a FIDO2 security key: register and sign in to websites, confirmed with PROG | a web browser |
| [hello](apps/hello) | `io.github.0xakuti.tiffin.hello` | the SDK's example: hello, its identity, sealing a note | `apps/hello/host/tiffin-hello.py` |

Install (with the [tiffin CLI](https://github.com/0xAkuti/tiffin): `pipx install git+https://github.com/0xAkuti/tiffin`):

```sh
tiffin search
tiffin install totp          # by name from index.json, checked against the developer it names
tiffin-totp add github JBSWY3DPEHPK3PXP
tiffin-totp code
```

All apps are signed with the Tiffin developer key `f8d612f1838b9601`
(`f8d612f1838b9601c897fec67c5026cb0125b335a95df0512493e626b079474c`).

## Layout

```
apps/<app>/          one package per app; [package.metadata.tiffin] in its Cargo.toml
libs/                crates shared with host tools (frame protocols, OTP)
index.json           the app index: `tiffin index add https://raw.githubusercontent.com/0xAkuti/tiffin-apps/main/index.json`
.github/workflows/   ci.yml (build every app), release.yml (signed release on a v* tag)
```

## Build

```sh
cargo tiffin setup                       # once
cargo tiffin build                       # target/tiffin/*.tfn, signed with your developer key
cargo test -p tiffin-otp -p tiffin-age-api -p tiffin-ctap  # host tests
```

A build with your own key makes your own apps (other identities, other keys), not Tiffin's.
To check a release against this source: `cargo tiffin verify tiffin-totp-1.1.0.tfn -p tiffin-totp`.

Release: push a `v*` tag; the workflow builds with the `TIFFIN_DEVELOPER_KEY` secret, checks
that `index.json` names the key that signed the packages, and publishes them.
