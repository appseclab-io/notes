const crypto = require('./lib/crypto.js');

// Encrypt with RSA: OAEP and SHA-256. The module re-exported by a file of the project. The name from an environment variable, with a default.
function run({ publicKey, secret }) {
  return crypto.publicEncrypt({ key: publicKey, oaepHash: process.env.OAEP_HASH || 'sha256' }, secret);
}

module.exports = { run };
