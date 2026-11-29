const publicEncrypt = require('node:crypto').publicEncrypt;

// Encrypt with RSA: OAEP and SHA-256. The function as a property of the require call. The name in a parameter with a default value.
function run({ publicKey, secret }, hash = 'sha256') {
  return publicEncrypt({ key: publicKey, oaepHash: hash }, secret);
}

module.exports = { run };
