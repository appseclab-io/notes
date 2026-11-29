// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. require inside the function. The name in a variable set on another line.
function run({ publicKey, secret }) {
  const { CompactEncrypt } = require('jose');
  let algorithm;
  algorithm = 'RSA-OAEP-256';
  return new CompactEncrypt(secret).setProtectedHeader({ alg: algorithm, enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
