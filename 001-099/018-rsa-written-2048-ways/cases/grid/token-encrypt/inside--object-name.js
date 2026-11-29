// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. require inside the function. The object under a name, inside the function.
function run({ publicKey, secret }) {
  const { CompactEncrypt } = require('jose');
  const header = { alg: 'RSA-OAEP-256', enc: 'A256GCM' };
  return new CompactEncrypt(secret).setProtectedHeader(header).encrypt(publicKey);
}

module.exports = { run };
