const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const read = (f) => fs.readFileSync(path.join(__dirname, f));
async function run() {
  const cert = new crypto.X509Certificate(read('f6.crt'));
  const data = Buffer.from('release 1.0');
  const signature = crypto.sign('sha256', data, crypto.createPrivateKey(read('f6.key')));
  if (!crypto.verify('sha256', data, cert.publicKey, signature)) throw new Error('bad signature');
  return { sign: [cert.publicKey, data, signature, 'sha256'] };
}

module.exports = { run };
