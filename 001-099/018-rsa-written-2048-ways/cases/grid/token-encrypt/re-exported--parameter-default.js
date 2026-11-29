const { CompactEncrypt } = require('./lib/jose.js');

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The library re-exported by a file of the project. The name in a parameter with a default value.
function run({ publicKey, secret }, algorithm = 'RSA-OAEP-256') {
  return new CompactEncrypt(secret).setProtectedHeader({ alg: algorithm, enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
