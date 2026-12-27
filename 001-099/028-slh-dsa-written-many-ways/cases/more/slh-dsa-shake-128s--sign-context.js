const crypto = require('node:crypto');

// Make an SLH-DSA key pair and sign a release with a context string.
function run({ data }) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('slh-dsa-shake-128s');
  return { publicKey, privateKey, context: 'release', signature: crypto.sign(null, data, { key: privateKey, context: Buffer.from('release') }) };
}

module.exports = { run };
