// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. require inside the function. The name from an environment variable, with a default.
function run({ publicKey, secret }) {
  const { CompactEncrypt } = require('jose');
  return new CompactEncrypt(secret).setProtectedHeader({ alg: process.env.KEY_ALGORITHM || 'RSA-OAEP-256', enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
