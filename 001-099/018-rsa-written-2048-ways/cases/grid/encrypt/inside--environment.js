// Encrypt with RSA: OAEP and SHA-256. require inside the function. The name from an environment variable, with a default.
function run({ publicKey, secret }) {
  const crypto = require('node:crypto');
  return crypto.publicEncrypt({ key: publicKey, oaepHash: process.env.OAEP_HASH || 'sha256' }, secret);
}

module.exports = { run };
