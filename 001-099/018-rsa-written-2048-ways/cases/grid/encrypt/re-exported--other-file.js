const crypto = require('./lib/crypto.js');
const settings = require('./settings.js');

// Encrypt with RSA: OAEP and SHA-256. The module re-exported by a file of the project. The name from another file of the project.
function run({ publicKey, secret }) {
  return crypto.publicEncrypt({ key: publicKey, oaepHash: settings.oaepHash }, secret);
}

module.exports = { run };
