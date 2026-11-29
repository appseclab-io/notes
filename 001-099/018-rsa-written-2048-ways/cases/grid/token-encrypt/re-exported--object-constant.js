const { CompactEncrypt } = require('./lib/jose.js');

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The library re-exported by a file of the project. The object in a constant of the file.
const HEADER = { alg: 'RSA-OAEP-256', enc: 'A256GCM' };

function run({ publicKey, secret }) {
  return new CompactEncrypt(secret).setProtectedHeader(HEADER).encrypt(publicKey);
}

module.exports = { run };
