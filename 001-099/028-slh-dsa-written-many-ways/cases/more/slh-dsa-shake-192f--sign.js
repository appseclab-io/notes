const crypto = require('node:crypto');

// Make an SLH-DSA key pair and sign a release with it.
function run({ data }) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('slh-dsa-shake-192f');
  return { publicKey, privateKey, signature: crypto.sign(null, data, privateKey) };
}

module.exports = { run };
