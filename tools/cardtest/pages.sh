#!/bin/bash
# The card apps' pages, checked by the programs people use (in the cardtest image): /work holds the
# records pages.mjs left (the cards the pages set up) and the public keys they made.
set -euo pipefail
cd "$(mktemp -d)"
export GNUPGHOME=$PWD/gnupg
mkdir -m 700 "$GNUPGHOME"
echo disable-ccid > "$GNUPGHOME/scdaemon.conf"
printf 'pinentry-program /cardtest/pinentry\nenable-ssh-support\n' > "$GNUPGHOME/gpg-agent.conf"
export USER_PIN=654321 ADMIN_PIN=87654321

pcscd --disable-polkit
TIFFIN_VICC_RECORDS=/work/records /cardtest/tiffin-vicc 2> vicc.log &
fail() {
    echo "FAIL $1"
    echo "--- vicc log"; tail -40 vicc.log
    exit 1
}
pass() { echo "PASS $1"; }

# the page's public key, imported, is the card's
gpg --batch --import /work/openpgp.asc 2> import.log || { cat import.log; fail "import"; }
gpg --check-signatures test@example.org > sigs 2>&1 || { cat sigs; fail "self-signatures"; }
grep -q "^sig!" sigs || { cat sigs; fail "good self-signatures"; }
[ "$(grep -c '^sig!' sigs)" = 3 ] || { cat sigs; fail "three good signatures (user ID and two subkeys)"; }
gpg --batch --import /work/openpgp-again.asc 2> import2.log || { cat import2.log; fail "import again"; }
pass "the public keys import, signed"

for _ in $(seq 50); do gpg --card-status > status 2>&1 && break; sleep 0.2; done
grep -q "Name of cardholder: Tiffin Test" status || { cat status; fail "cardholder"; }
for fp in $(cat /work/openpgp.fpr); do
    gpg --with-colons --fingerprint test@example.org | grep -q "^fpr:::::::::$fp:" || fail "key $fp in the keyring"
    tr -d ' ' < status | grep -q "$fp" || { cat status; fail "fingerprint $fp on the card"; }
done
gpg -K test@example.org > secret 2>&1
grep -q "^sec>" secret || { cat secret; fail "the card's keys linked"; }
[ "$(grep -c '^ssb>' secret)" = 2 ] || { cat secret; fail "both subkeys on the card"; }
pass "gpg --card-status links them"

echo "hello from the page's keys" > m
gpg --batch --yes -u test@example.org --sign -o m.gpg m 2> sign.log || { cat sign.log; fail "sign"; }
gpg --batch --verify m.gpg 2> verify.log || { cat verify.log; fail "verify"; }
gpg --batch --yes --trust-model always -r test@example.org -e -o m.enc m
gpg --batch -d m.enc 2> dec.log > m.dec || { cat dec.log; fail "decrypt"; }
cmp -s m m.dec || fail "decrypted text"
pass "sign, verify, encrypt and decrypt"

export SSH_AUTH_SOCK=$(gpgconf --list-dirs agent-ssh-socket)
ssh-add -L > agent.pub 2> ssh.log || { cat ssh.log; fail "ssh-add"; }
[ "$(cut -d' ' -f1,2 /work/openpgp-ssh.pub)" = "$(grep cardno agent.pub | cut -d' ' -f1,2)" ] || { cat agent.pub /work/openpgp-ssh.pub; fail "the page's ssh key is gpg-agent's"; }
pass "the page's ssh key"
