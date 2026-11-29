const publicEncrypt = require('node:crypto').publicEncrypt;

// Encrypt with RSA: OAEP and SHA-256. The function as a property of the require call. The control: written in the call.
function run({ publicKey, secret }) {
  return publicEncrypt({ key: publicKey, oaepHash: 'sha256' }, secret);
}

module.exports = { run };
