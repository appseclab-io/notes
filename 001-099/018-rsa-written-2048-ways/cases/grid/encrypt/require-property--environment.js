const publicEncrypt = require('node:crypto').publicEncrypt;

// Encrypt with RSA: OAEP and SHA-256. The function as a property of the require call. The name from an environment variable, with a default.
function run({ publicKey, secret }) {
  return publicEncrypt({ key: publicKey, oaepHash: process.env.OAEP_HASH || 'sha256' }, secret);
}

module.exports = { run };
