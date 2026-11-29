const { publicEncrypt } = require('node:crypto');

// Encrypt with RSA: OAEP and SHA-256. The function taken by name from the module. The name in a variable set on another line.
function run({ publicKey, secret }) {
  let hash;
  hash = 'sha256';
  return publicEncrypt({ key: publicKey, oaepHash: hash }, secret);
}

module.exports = { run };
