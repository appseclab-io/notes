const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const read = (f) => fs.readFileSync(path.join(__dirname, f));
async function run() {
  const cert = new crypto.X509Certificate(read('f4.crt'));
  const data = Buffer.from('release 1.0');
  const signature = crypto.sign(null, data, crypto.createPrivateKey(read('f4.key')));
  if (!crypto.verify(null, data, cert.publicKey, signature)) throw new Error('bad signature');
  return { sign: [cert.publicKey, data, signature, null] };
}

module.exports = { run };
