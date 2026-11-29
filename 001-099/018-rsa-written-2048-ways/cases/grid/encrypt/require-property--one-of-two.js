const publicEncrypt = require('node:crypto').publicEncrypt;

// Encrypt with RSA: OAEP and SHA-256. The function as a property of the require call. One of two names, both RSA.
function run({ publicKey, secret }, other) {
  return publicEncrypt({ key: publicKey, oaepHash: other ? 'sha512' : 'sha256' }, secret);
}

module.exports = { run };
