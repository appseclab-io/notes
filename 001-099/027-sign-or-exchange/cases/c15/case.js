const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const read = (f) => fs.readFileSync(path.join(__dirname, f));
async function run() {
  const privateKey = crypto.createPrivateKey(read('f1.key'));
  const publicKey = crypto.createPublicKey(privateKey);
  const data = Buffer.from('release 1.0');
  return { sign: [publicKey, data, crypto.sign('sha256', data, privateKey), 'sha256'] };
}

module.exports = { run };
