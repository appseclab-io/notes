const crypto = require('node:crypto');

// The key is P-256, so the signature is ECDSA.
function run({ data }) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return { signature: crypto.createSign('sha256').update(data).sign(privateKey), publicKey };
}

module.exports = { run };
