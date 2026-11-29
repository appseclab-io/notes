const publicEncrypt = require('node:crypto').publicEncrypt;

// Encrypt with RSA: OAEP and SHA-256. The function as a property of the require call. The name in a constant of the file.
const OAEP_HASH = 'sha256';

function run({ publicKey, secret }) {
  return publicEncrypt({ key: publicKey, oaepHash: OAEP_HASH }, secret);
}

module.exports = { run };
