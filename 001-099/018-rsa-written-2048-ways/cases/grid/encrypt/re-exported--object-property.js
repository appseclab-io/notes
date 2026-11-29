const crypto = require('./lib/crypto.js');

// Encrypt with RSA: OAEP and SHA-256. The module re-exported by a file of the project. The name in a property of an object of the file.
const settings = { oaepHash: 'sha256' };

function run({ publicKey, secret }) {
  return crypto.publicEncrypt({ key: publicKey, oaepHash: settings.oaepHash }, secret);
}

module.exports = { run };
