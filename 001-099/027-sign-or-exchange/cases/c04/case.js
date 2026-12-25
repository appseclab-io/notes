const crypto = require('node:crypto');

async function run() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const data = Buffer.from('release 1.0');
  const signature = crypto.sign(null, data, privateKey);
  return { sign: [publicKey, data, signature, null] };
}

module.exports = { run };
