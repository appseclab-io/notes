const jose = require('jose');

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The library under a name. The object in a constant of the file.
const HEADER = { alg: 'RSA-OAEP-256', enc: 'A256GCM' };

function run({ publicKey, secret }) {
  return new jose.CompactEncrypt(secret).setProtectedHeader(HEADER).encrypt(publicKey);
}

module.exports = { run };
