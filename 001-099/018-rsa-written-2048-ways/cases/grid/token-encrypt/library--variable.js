const jose = require('jose');

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The library under a name. The name in a variable set on another line.
function run({ publicKey, secret }) {
  let algorithm;
  algorithm = 'RSA-OAEP-256';
  return new jose.CompactEncrypt(secret).setProtectedHeader({ alg: algorithm, enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
