const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const read = (f) => fs.readFileSync(path.join(__dirname, f));
async function run() {
  const recipient = crypto.createPrivateKey(read('f3.key'));
  const ephemeral = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const s1 = crypto.diffieHellman({ privateKey: ephemeral.privateKey, publicKey: crypto.createPublicKey(recipient) });
  const s2 = crypto.diffieHellman({ privateKey: recipient, publicKey: ephemeral.publicKey });
  const key = Buffer.from(crypto.hkdfSync('sha256', s1, Buffer.alloc(0), 'lab', 32));
  const iv = crypto.randomBytes(12);
  crypto.createCipheriv('aes-256-gcm', key, iv).update('secret');
  return { derive: [s1, s2, ephemeral.publicKey] };
}

module.exports = { run };
