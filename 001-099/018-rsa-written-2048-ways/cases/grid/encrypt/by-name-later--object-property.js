const crypto = require('node:crypto');

const { publicEncrypt } = crypto;

// Encrypt with RSA: OAEP and SHA-256. The function taken by name on a later line. The name in a property of an object of the file.
const settings = { oaepHash: 'sha256' };

function run({ publicKey, secret }) {
  return publicEncrypt({ key: publicKey, oaepHash: settings.oaepHash }, secret);
}

module.exports = { run };
