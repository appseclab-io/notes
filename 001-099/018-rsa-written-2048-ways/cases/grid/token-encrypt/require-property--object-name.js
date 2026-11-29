const CompactEncrypt = require('jose').CompactEncrypt;

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The class as a property of the require call. The object under a name, inside the function.
function run({ publicKey, secret }) {
  const header = { alg: 'RSA-OAEP-256', enc: 'A256GCM' };
  return new CompactEncrypt(secret).setProtectedHeader(header).encrypt(publicKey);
}

module.exports = { run };
