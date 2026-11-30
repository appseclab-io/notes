// Runs every use of uses/ once and checks it with code of our own: each one must seal a
// 32-byte secret with its public key into one 2,048-bit block. Then it prints what
// Node.js itself reads from each public key, the two numbers a public key holds.
//
// usage: node run-uses.js      (after make-keys.py; it opens no connection)
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const uses = path.join(__dirname, 'uses');
const keys = ['control', 'close', 'shared-a', 'shared-b', 'small-d', 'e3'];
let failed = 0;

console.log('use\t\t\tsealed\tmodulus\tpublic exponent');
for (const key of keys) {
  const file = `seal-${key}.js`;
  let sealed;
  try {
    sealed = require(path.join(uses, file)).seal(crypto.randomBytes(32));
  } catch (error) {
    failed += 1;
    console.log(`${file}\tFAILED: ${error.message}`);
    continue;
  }
  const ok = sealed.length === 256;
  if (!ok) failed += 1;
  const details = crypto.createPublicKey(fs.readFileSync(path.join(uses, 'keys', `${key}.pub`))).asymmetricKeyDetails;
  const exponent = details.publicExponent;
  const shown = exponent < 1000000n ? exponent.toString() : `${exponent.toString(2).length} bits`;
  console.log(`${file.padEnd(20)}\t${ok ? `${sealed.length} B` : 'WRONG'}\t${details.modulusLength}\t${shown}`);
}
console.log(failed ? `\n${failed} use(s) failed` : `\nall ${keys.length} uses sealed a secret`);
process.exitCode = failed ? 1 : 0;
