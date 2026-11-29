// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. require inside the function. The name in a constant inside the function.
function run({ publicKey, secret }) {
  const { CompactEncrypt } = require('jose');
  const algorithm = 'RSA-OAEP-256';
  return new CompactEncrypt(secret).setProtectedHeader({ alg: algorithm, enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
