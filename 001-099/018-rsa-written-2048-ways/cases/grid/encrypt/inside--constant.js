// Encrypt with RSA: OAEP and SHA-256. require inside the function. The name in a constant of the file.
const OAEP_HASH = 'sha256';

function run({ publicKey, secret }) {
  const crypto = require('node:crypto');
  return crypto.publicEncrypt({ key: publicKey, oaepHash: OAEP_HASH }, secret);
}

module.exports = { run };
