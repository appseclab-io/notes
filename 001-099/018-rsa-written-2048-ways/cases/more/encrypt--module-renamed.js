const nodeCrypto = require('node:crypto');

// Encrypt with RSA: OAEP and SHA-256. The module under another name. The control: written in the call.
function run({ publicKey, secret }) {
  return nodeCrypto.publicEncrypt({ key: publicKey, oaepHash: 'sha256' }, secret);
}

module.exports = { run };
