const { publicEncrypt } = require('node:crypto');

// Encrypt with RSA: OAEP and SHA-256. The function taken by name from the module. The name as two strings joined with +.
function run({ publicKey, secret }) {
  return publicEncrypt({ key: publicKey, oaepHash: 'sha' + '256' }, secret);
}

module.exports = { run };
