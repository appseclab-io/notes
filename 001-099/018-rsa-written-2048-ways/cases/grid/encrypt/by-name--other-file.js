const { publicEncrypt } = require('node:crypto');
const settings = require('./settings.js');

// Encrypt with RSA: OAEP and SHA-256. The function taken by name from the module. The name from another file of the project.
function run({ publicKey, secret }) {
  return publicEncrypt({ key: publicKey, oaepHash: settings.oaepHash }, secret);
}

module.exports = { run };
