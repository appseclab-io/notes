const { CompactEncrypt } = require('jose');

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The control: the class taken by name from require('jose'). The name in a variable set on another line.
function run({ publicKey, secret }) {
  let algorithm;
  algorithm = 'RSA-OAEP-256';
  return new CompactEncrypt(secret).setProtectedHeader({ alg: algorithm, enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
