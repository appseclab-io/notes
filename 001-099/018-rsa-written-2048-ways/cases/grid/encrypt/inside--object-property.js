// Encrypt with RSA: OAEP and SHA-256. require inside the function. The name in a property of an object of the file.
const settings = { oaepHash: 'sha256' };

function run({ publicKey, secret }) {
  const crypto = require('node:crypto');
  return crypto.publicEncrypt({ key: publicKey, oaepHash: settings.oaepHash }, secret);
}

module.exports = { run };
