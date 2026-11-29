// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. require inside the function. The name in a template literal with a constant inside.
function run({ publicKey, secret }) {
  const { CompactEncrypt } = require('jose');
  const bits = 256;
  return new CompactEncrypt(secret).setProtectedHeader({ alg: `RSA-OAEP-${bits}`, enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
