// SPDX-License-Identifier: Apache-2.0
// The card apps' pages (apps/openpgp/page.html, apps/piv/page.html) against tiffin-vicc: their
// card scripts run here as they run in the page, through `tiffin-vicc --stdio` (the cards' frames
// sessions), with the records kept in OUT. pages.sh then checks the result with GnuPG and OpenSSH.
//
//   node tools/cardtest/pages.mjs TIFFIN-VICC OUT
import { spawn } from "node:child_process";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";

const [vicc, out] = process.argv.slice(2);
const apps = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "apps");
mkdirSync(out, { recursive: true });

/** The page's script `id`, run: what it puts on globalThis. */
function pageScript(app, id) {
  const html = readFileSync(join(apps, app, "page.html"), "utf8");
  const src = html.match(new RegExp(`<script id="${id}">([\\s\\S]*?)</script>`))?.[1];
  assert.ok(src, `${app}: no <script id="${id}">`);
  new Function(src)();
  return globalThis[id];
}

/** tiffin-vicc on stdin and stdout: a send(command) as the page's. */
function card(records = join(out, "records")) {
  const p = spawn(vicc, ["--stdio"], { env: { ...process.env, TIFFIN_VICC_RECORDS: records }, stdio: ["pipe", "pipe", "inherit"] });
  let buf = Buffer.alloc(0);
  let waiting = null;
  p.stdout.on("data", (d) => {
    buf = Buffer.concat([buf, d]);
    if (waiting && buf.length >= 2 && buf.length >= 2 + buf.readUInt16BE(0)) {
      const n = buf.readUInt16BE(0);
      const r = new Uint8Array(buf.subarray(2, 2 + n));
      buf = buf.subarray(2 + n);
      const w = waiting;
      waiting = null;
      w(r);
    }
  });
  const touches = [];
  const send = (command, touch) => {
    if (touch) touches.push(touch);
    return new Promise((ok) => {
      waiting = ok;
      p.stdin.write(Buffer.concat([Buffer.from([command.length >> 8, command.length & 255]), Buffer.from(command)]));
    });
  };
  return { send, touches, close: () => p.stdin.end() };
}

async function rejects(p, message) {
  await assert.rejects(p, (e) => (assert.match(e.message, message), true));
}

// --- OpenPGP card
{
  const P = pageScript("openpgp", "pgp");
  const c = card();
  let st = await P.status(c.send);
  assert.deepEqual(st.tries, { pin: 3, reset: 0, admin: 3 });
  assert.ok(st.keys.every((k) => !k.fingerprint));
  await rejects(P.changePin(c.send, 0x81, "000000", "654321"), /Wrong PIN, 2 tries left/);
  await P.changePin(c.send, 0x81, "123456", "654321");
  await P.changePin(c.send, 0x83, "12345678", "87654321");
  await rejects(P.exportKey(c.send, { pin: "654321", name: "x", email: "", now: 1 }), /no keys/);
  const now = Math.floor(Date.now() / 1000) - 60;
  const made = await P.makeKeys(c.send, { admin: "87654321", pin: "654321", name: "Tiffin Test", email: "test@example.org", now });
  assert.equal(c.touches.length, 3, "a touch for each of the three signatures");
  st = await P.status(c.send);
  assert.deepEqual(st.keys.map((k) => k.fingerprint), made.keys.map((k) => k.fingerprint));
  assert.equal(st.name, "Tiffin Test");
  assert.equal(st.email, "test@example.org");
  assert.equal(st.signatures, 3);
  // the public key again, later: the same keys
  const again = await P.exportKey(c.send, { pin: "654321", name: "Tiffin Test", email: "test@example.org", now: now + 30 });
  assert.deepEqual(again.keys.map((k) => k.fingerprint), made.keys.map((k) => k.fingerprint));
  writeFileSync(join(out, "openpgp.asc"), made.block);
  writeFileSync(join(out, "openpgp-again.asc"), again.block);
  writeFileSync(join(out, "openpgp-ssh.pub"), P.sshKey(await P.publicKey(c.send, st.keys[2]), "test") + "\n");
  writeFileSync(join(out, "openpgp.fpr"), made.keys.map((k) => k.fingerprint).join("\n") + "\n");
  c.close();
  console.log("PASS openpgp page: PINs, keys, public key");
}

// --- PIV card
{
  const C = pageScript("piv", "piv");
  const c = card();
  let st = await C.status(c.send);
  assert.equal(st.tries, 3);
  assert.equal(st.certs.length, 3);
  await rejects(C.changePin(c.send, "000000", "654321"), /Wrong PIN, 2 tries left/);
  await rejects(C.changePin(c.send, "123456", "12345"), /6 to 8 characters/);
  await C.changePin(c.send, "123456", "654321");
  await C.changePuk(c.send, "12345678", "87654321");
  // a blocked PIN, unblocked with the PUK
  for (let i = 0; i < 3; i++) await C.changePin(c.send, "999999", "111111").catch(() => {});
  assert.equal(await C.pinTries(c.send), 0);
  await rejects(C.unblock(c.send, "00000000", "654321"), /Wrong PUK, 2 tries left/);
  await C.unblock(c.send, "87654321", "654321");
  assert.equal(await C.pinTries(c.send), 3);
  st = await C.status(c.send);
  writeFileSync(join(out, "piv-9a.pem"), C.pem(st.certs[0].der));
  writeFileSync(join(out, "piv-ssh.pub"), C.sshKey(C.publicKey(st.certs[0].der), "piv") + "\n");
  c.close();

  // a reset, on a card of its own: new keys, the default PIN and PUK
  const r = card(join(out, "reset"));
  const before = await C.status(r.send);
  await C.changePin(r.send, "123456", "654321");
  await C.reset(r.send);
  const after = await C.status(r.send);
  assert.notEqual(after.certs[0].id, before.certs[0].id);
  assert.equal(after.tries, 3);
  await C.changePin(r.send, "123456", "135791");
  await C.changePuk(r.send, "12345678", "24680246");
  r.close();
  console.log("PASS piv page: PINs, PUK, unblock, reset, certificates");
}
