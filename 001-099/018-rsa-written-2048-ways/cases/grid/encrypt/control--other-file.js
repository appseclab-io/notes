const crypto = require('node:crypto');
const settings = require('./settings.js');

// Encrypt with RSA: OAEP and SHA-256. The control: const crypto = require('node:crypto'). The name from another file of the project.
function run({ publicKey, secret }) {
  return crypto.publicEncrypt({ key: publicKey, oaepHash: settings.oaepHash }, secret);
}

module.exports = { run };
