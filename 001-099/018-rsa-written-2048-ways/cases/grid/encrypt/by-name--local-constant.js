const { publicEncrypt } = require('node:crypto');

// Encrypt with RSA: OAEP and SHA-256. The function taken by name from the module. The name in a constant inside the function.
function run({ publicKey, secret }) {
  const hash = 'sha256';
  return publicEncrypt({ key: publicKey, oaepHash: hash }, secret);
}

module.exports = { run };
