# Bao apps

The apps of the Bao project, built with the [Bao SDK](https://github.com/0xAkuti/bao-sdk). This
repository is also the example of how an app repository is laid out.

| App | Id | What it does | On the computer |
| --- | --- | --- | --- |
| [age](apps/age) | `org.bao.age` | decrypts [age](https://age-encryption.org) files with a key that never leaves the device | `age -d -i bao.txt` with `age-plugin-bao` |
| [totp](apps/totp) | `org.bao.totp` | one-time login codes from secrets only this device can open | `bao-totp` |
| [hello](apps/hello) | `org.bao.hello` | the SDK's example: hello, its identity, sealing a note | `apps/hello/host/bao-hello.py` |

Install (with the [bao CLI](https://github.com/0xAkuti/bao): `pipx install git+https://github.com/0xAkuti/bao`):

```sh
bao search
bao install totp          # by name from index.json, checked against the developer it names
bao-totp add github JBSWY3DPEHPK3PXP
bao-totp code
```

All apps are signed with the Bao developer key `f8d612f1838b9601`
(`f8d612f1838b9601c897fec67c5026cb0125b335a95df0512493e626b079474c`).

## Layout

```
apps/<app>/          one package per app; [package.metadata.bao] in its Cargo.toml
libs/                crates shared with host tools (frame protocols, OTP)
index.json           the app index: `bao index add https://raw.githubusercontent.com/0xAkuti/bao-apps/main/index.json`
.github/workflows/   ci.yml (build every app), release.yml (signed release on a v* tag)
```

## Build

```sh
cargo bao setup                       # once
cargo bao build                       # target/bao/*.baopkg, signed with your developer key
cargo test -p bao-otp -p bao-age-api  # host tests
```

A build with your own key makes your own apps (other identities, other keys), not Bao's.
To check a release against this source: `cargo bao verify bao-totp-1.0.0.baopkg -p bao-totp`.

Release: push a `v*` tag; the workflow builds with the `BAO_DEVELOPER_KEY` secret, checks
that `index.json` names the key that signed the packages, and publishes them.
