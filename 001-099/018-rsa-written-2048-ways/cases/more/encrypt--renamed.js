const { publicEncrypt: seal } = require('node:crypto');

// Encrypt with RSA: OAEP and SHA-256. The function taken under another name. The control: written in the call.
function run({ publicKey, secret }) {
  return seal({ key: publicKey, oaepHash: 'sha256' }, secret);
}

module.exports = { run };
