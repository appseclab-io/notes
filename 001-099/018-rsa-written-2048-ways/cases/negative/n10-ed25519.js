const crypto = require('node:crypto');

// Nothing here is RSA.
function run({ data }) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return { signature: crypto.sign(null, data, privateKey), publicKey };
}

module.exports = { run };
