const crypto = require('node:crypto');

const encrypt = crypto.publicEncrypt;

// Encrypt with RSA: OAEP and SHA-256. The function kept in a variable. The name in a property of an object of the file.
const settings = { oaepHash: 'sha256' };

function run({ publicKey, secret }) {
  return encrypt({ key: publicKey, oaepHash: settings.oaepHash }, secret);
}

module.exports = { run };
