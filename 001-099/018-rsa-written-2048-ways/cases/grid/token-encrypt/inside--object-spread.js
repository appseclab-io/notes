// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. require inside the function. The object spread from a base.
const BASE = { alg: 'RSA-OAEP-256', enc: 'A256GCM' };

function run({ publicKey, secret }) {
  const { CompactEncrypt } = require('jose');
  return new CompactEncrypt(secret).setProtectedHeader({ ...BASE }).encrypt(publicKey);
}

module.exports = { run };
