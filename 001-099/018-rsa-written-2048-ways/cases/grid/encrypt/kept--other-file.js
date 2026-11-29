const crypto = require('node:crypto');
const settings = require('./settings.js');

const encrypt = crypto.publicEncrypt;

// Encrypt with RSA: OAEP and SHA-256. The function kept in a variable. The name from another file of the project.
function run({ publicKey, secret }) {
  return encrypt({ key: publicKey, oaepHash: settings.oaepHash }, secret);
}

module.exports = { run };
