const crypto = require('crypto');
const settings = require('./settings.js');

// Encrypt with RSA: OAEP and SHA-256. require('crypto'), without the node: prefix. The name from another file of the project.
function run({ publicKey, secret }) {
  return crypto.publicEncrypt({ key: publicKey, oaepHash: settings.oaepHash }, secret);
}

module.exports = { run };
