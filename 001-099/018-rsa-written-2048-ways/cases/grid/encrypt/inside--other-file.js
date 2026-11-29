const settings = require('./settings.js');

// Encrypt with RSA: OAEP and SHA-256. require inside the function. The name from another file of the project.
function run({ publicKey, secret }) {
  const crypto = require('node:crypto');
  return crypto.publicEncrypt({ key: publicKey, oaepHash: settings.oaepHash }, secret);
}

module.exports = { run };
