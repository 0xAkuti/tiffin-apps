#!/bin/bash
# The OpenPGP card applet with GnuPG and OpenSSH, through pcscd and vpcd (in the cardtest image).
set -euo pipefail
cd "$(mktemp -d)"
export GNUPGHOME=$PWD/gnupg
mkdir -m 700 "$GNUPGHOME"
echo disable-ccid > "$GNUPGHOME/scdaemon.conf"
printf 'pinentry-program /cardtest/pinentry\nenable-ssh-support\n' > "$GNUPGHOME/gpg-agent.conf"

pcscd --disable-polkit
/cardtest/tiffin-vicc 2> vicc.log &
fail() {
    echo "FAIL $1"
    echo "--- vicc log"; tail -40 vicc.log
    exit 1
}
pass() { echo "PASS $1"; }

for _ in $(seq 50); do gpg --card-status > status 2>&1 && break; sleep 0.2; done
grep -q "Version ..........: 3.4" status || { cat status; fail "card status"; }
grep -q "Signature key ....: \[none\]" status || fail "no keys yet"
grep -Eq "UIF setting ......: Sign=(on|permanent) Decrypt=(on|permanent) Auth=(on|permanent)" status || { cat status; fail "touch flags"; }
pass "card status"

python3 /cardtest/gpgdrive.py admin generate -- cardedit.genkeys.replace_keys=y keygen.valid=0 \
    "keygen.name=Tiffin Test" keygen.email=test@example.org keygen.comment= keygen.userid.cmd=O > gen.log 2>&1 \
    || { cat gen.log; fail "generate"; }
gpg --card-status > status 2>&1
grep -q "Signature key ....: [0-9A-F]" status || { cat status; fail "keys on the card"; }
grep -q "Key attributes ...: ed25519 cv25519 ed25519" status || { cat status; fail "key attributes"; }
pass "generate on the card"

echo "hello from the card" > m
gpg --batch --yes -u test@example.org --sign -o m.gpg m 2> sign.log || { cat sign.log; fail "sign"; }
gpg --batch --verify m.gpg 2> verify.log || { cat verify.log; fail "verify"; }
grep -q 'Good signature from "Tiffin Test <test@example.org>"' verify.log || { cat verify.log; fail "good signature"; }
pass "sign and verify"

gpg --batch --yes --trust-model always -r test@example.org -e -o m.enc m
gpg --batch -d m.enc 2> dec.log > m.dec || { cat dec.log; fail "decrypt"; }
cmp -s m m.dec || fail "decrypted text"
pass "encrypt and decrypt"

export SSH_AUTH_SOCK=$(gpgconf --list-dirs agent-ssh-socket)
ssh-add -L > key.pub 2> ssh.log || { cat ssh.log; fail "ssh-add"; }
grep -q "^ssh-ed25519 .* cardno:" key.pub || { cat key.pub; fail "ssh key from the card"; }
gpg --export-ssh-key test@example.org | cut -d' ' -f1,2 > exported
[ "$(cut -d' ' -f1,2 key.pub)" = "$(cat exported)" ] || fail "ssh key matches the authentication key"
ssh-keygen -q -Y sign -f key.pub -n file m 2> ssh.log || { cat ssh.log; fail "ssh signature"; }
echo "test@example.org $(cut -d' ' -f1,2 key.pub)" > allowed
ssh-keygen -q -Y verify -f allowed -I test@example.org -n file -s m.sig < m || fail "ssh signature verifies"
pass "ssh with the authentication key"

python3 /cardtest/gpgdrive.py admin factory-reset -- cardedit.factory-reset.proceed=y cardedit.factory-reset.really=yes \
    > reset.log 2>&1 || { cat reset.log; fail "factory reset"; }
gpg --card-status > status 2>&1
grep -q "Signature key ....: \[none\]" status || { cat status; fail "no keys after a reset"; }
pass "factory reset"
echo "touches: $(grep -c 'touch for' vicc.log)"
