// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. require inside the function. The name in a parameter with a default value.
function run({ publicKey, secret }, algorithm = 'RSA-OAEP-256') {
  const { CompactEncrypt } = require('jose');
  return new CompactEncrypt(secret).setProtectedHeader({ alg: algorithm, enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
