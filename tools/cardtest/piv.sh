#!/bin/bash
# The PIV applet with OpenSC (PKCS#11) and OpenSSH, through pcscd and vpcd (in the cardtest image).
set -euo pipefail
cd "$(mktemp -d)"
MOD=/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so

pcscd --disable-polkit
/cardtest/tiffin-vicc 2> vicc.log &
fail() {
    echo "FAIL $1"
    echo "--- vicc log"; tail -40 vicc.log
    exit 1
}
pass() { echo "PASS $1"; }

for _ in $(seq 50); do opensc-tool -n > name 2>&1 && grep -q "Personal Identity Verification" name && break; sleep 0.2; done
grep -q "Personal Identity Verification" name || { cat name; fail "OpenSC sees a PIV card"; }
pass "OpenSC sees a PIV card"

pkcs15-tool --list-certificates > certs 2>&1 || { cat certs; fail "list certificates"; }
for n in "PIV Authentication" "Digital Signature" "Key Management"; do
    grep -q "Certificate for $n" certs || { cat certs; fail "certificate for $n"; }
done
pkcs15-tool --read-certificate 01 > auth.pem 2> err || { cat err; fail "read the authentication certificate"; }
openssl x509 -in auth.pem -noout -subject -ext keyUsage > auth.txt
grep -q "CN *= *Tiffin [0-9A-F]\{8\} PIV Authentication" auth.txt || { cat auth.txt; fail "certificate subject"; }
openssl verify -CAfile auth.pem auth.pem > /dev/null || fail "self-signed certificate verifies"
pkcs15-tool --read-certificate 03 > km.pem 2> err || { cat err; fail "read the key management certificate"; }
openssl verify -CAfile km.pem km.pem > /dev/null || fail "key management certificate verifies"
pass "three self-signed certificates, made by the card"

echo "hello from the card" > m
openssl dgst -sha256 -binary m > m.sha256
pkcs11-tool --module $MOD --login --pin 123456 --id 01 --sign -m ECDSA --signature-format openssl -i m.sha256 -o p11.sig > err 2>&1 \
    || { cat err; fail "PKCS#11 signature with 9A"; }
openssl x509 -in auth.pem -pubkey -noout > auth.pub
openssl pkeyutl -verify -pubin -inkey auth.pub -in m.sha256 -sigfile p11.sig > /dev/null || fail "9A signature verifies"
pass "PKCS#11 signature with 9A"

pkcs11-tool --module $MOD --login --pin 000000 --id 01 --sign -m ECDSA -i m.sha256 -o x > err 2>&1 && fail "a wrong PIN signs"
pkcs11-tool --module $MOD --login --pin 123456 --change-pin --new-pin 24681357 > err 2>&1 || { cat err; fail "change the PIN"; }
pkcs11-tool --module $MOD --login --pin 24681357 --id 01 --sign -m ECDSA -i m.sha256 -o x > err 2>&1 || { cat err; fail "sign with the new PIN"; }
pkcs11-tool --module $MOD --login --pin 24681357 --change-pin --new-pin 123456 > err 2>&1 || { cat err; fail "change the PIN back"; }
pass "PIN: a wrong one refused, changed"

ssh-keygen -D $MOD > ssh-keys 2> err || { cat err; fail "ssh-keygen -D"; }
grep -q "^ecdsa-sha2-nistp256 " ssh-keys || { cat ssh-keys; fail "ssh keys from the card"; }
eval "$(ssh-agent -s)" > /dev/null
printf '#!/bin/sh\necho 123456\n' > askpass && chmod +x askpass
SSH_ASKPASS=$PWD/askpass SSH_ASKPASS_REQUIRE=force DISPLAY=:0 ssh-add -s $MOD < /dev/null > err 2>&1 || { cat err; fail "ssh-add the card"; }
ssh-add -L > agent-keys
head -1 ssh-keys | cut -d' ' -f1,2 > key.pub
grep -qF "$(cat key.pub)" agent-keys || { cat agent-keys; fail "agent has the authentication key"; }
ssh-keygen -q -Y sign -f key.pub -n file m 2> err || { cat err; fail "ssh signature"; }
echo "test $(cat key.pub)" > allowed
ssh-keygen -q -Y verify -f allowed -I test -n file -s m.sig < m || fail "ssh signature verifies"
pass "ssh with the PIV authentication key"
echo "touches: $(grep -c 'touch for' vicc.log)"
