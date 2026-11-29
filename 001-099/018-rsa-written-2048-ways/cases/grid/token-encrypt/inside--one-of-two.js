// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. require inside the function. One of two names, both RSA.
function run({ publicKey, secret }, other) {
  const { CompactEncrypt } = require('jose');
  return new CompactEncrypt(secret).setProtectedHeader({ alg: other ? 'RSA-OAEP' : 'RSA-OAEP-256', enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
