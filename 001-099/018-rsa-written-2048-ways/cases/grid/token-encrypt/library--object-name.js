const jose = require('jose');

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The library under a name. The object under a name, inside the function.
function run({ publicKey, secret }) {
  const header = { alg: 'RSA-OAEP-256', enc: 'A256GCM' };
  return new jose.CompactEncrypt(secret).setProtectedHeader(header).encrypt(publicKey);
}

module.exports = { run };
